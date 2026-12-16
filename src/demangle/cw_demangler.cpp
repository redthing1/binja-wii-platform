#include "demangle/cw_demangler.hpp"

#include <cctype>
#include <cstdint>
#include <string>
#include <string_view>
#include <utility>
#include <vector>

namespace wii::demangle {

using namespace BinaryNinja;

namespace {

bool is_ascii_str(std::string_view s) {
  for (unsigned char c : s) {
    if (c >= 0x80 || c < 0x20) {
      return false;
    }
  }
  return true;
}

bool parse_usize(std::string_view& s, size_t& out) {
  if (s.empty() || !std::isdigit(static_cast<unsigned char>(s[0]))) {
    return false;
  }
  size_t val = 0;
  size_t i = 0;
  while (i < s.size() && std::isdigit(static_cast<unsigned char>(s[i]))) {
    const size_t d = static_cast<size_t>(s[i] - '0');
    if (val > (SIZE_MAX - d) / 10) {
      return false;
    }
    val = val * 10 + d;
    ++i;
  }
  out = val;
  s.remove_prefix(i);
  return true;
}

struct ParsedType {
  std::string pre;
  std::string post;
  Ref<Type> bn_type;
  bool is_varargs = false;
  bool is_void = false;
};

struct Parser {
  size_t addr_size = 4;
  int depth = 0;
  static constexpr int kMaxDepth = 64;

  struct QualStep {
    char kind;  // 'P' or 'R'
    bool is_const;
    bool is_volatile;
  };

  bool parse_template_args(std::string_view s, std::string& base_out, std::string& args_out) {
    if (++depth > kMaxDepth) {
      --depth;
      return false;
    }
    const size_t start = s.find('<');
    if (start == std::string_view::npos) {
      if (s.find('>') != std::string_view::npos) {
        --depth;
        return false;
      }
      base_out = std::string(s);
      args_out.clear();
      --depth;
      return true;
    }
    const size_t end = s.rfind('>');
    if (start == 0 || end == std::string_view::npos || end < start || end + 1 != s.size()) {
      --depth;
      return false;
    }
    base_out = std::string(s.substr(0, start));
    std::string_view args = s.substr(start + 1, end - start - 1);
    if (args.empty()) {
      --depth;
      return false;
    }
    args_out = "<";
    bool first = true;
    while (!args.empty()) {
      ParsedType pt;
      if (!parse_arg(args, pt, /*in_template=*/true) || pt.is_varargs) {
        --depth;
        return false;
      }
      if (!first) {
        args_out += ", ";
      }
      first = false;
      args_out += pt.pre;
      args_out += pt.post;
      if (args.empty()) {
        break;
      }
      if (args[0] != ',') {
        --depth;
        return false;
      }
      args.remove_prefix(1);
      if (args.empty()) {
        --depth;
        return false;  // Reject trailing comma in `<T,>`.
      }
    }
    args_out += ">";
    --depth;
    return true;
  }

  bool parse_name(std::string_view& s, std::string& short_name, std::string& full_name) {
    size_t sz = 0;
    if (!parse_usize(s, sz) || sz == 0 || s.size() < sz) {
      return false;
    }
    std::string_view raw = s.substr(0, sz);
    s.remove_prefix(sz);
    std::string base;
    std::string targs;
    if (!parse_template_args(raw, base, targs)) {
      return false;
    }
    short_name = base;
    full_name = base + targs;
    return true;
  }

  bool parse_qualified_name(std::string_view& s, std::string& last_class, std::vector<std::string>& parts) {
    parts.clear();
    if (!s.empty() && s[0] == 'Q') {
      if (s.size() < 3 || !std::isdigit(static_cast<unsigned char>(s[1]))) {
        return false;
      }
      const size_t count = static_cast<size_t>(s[1] - '0');
      if (count == 0) {
        return false;
      }
      s.remove_prefix(2);
      for (size_t i = 0; i < count; ++i) {
        std::string sn;
        std::string fn;
        if (!parse_name(s, sn, fn)) {
          return false;
        }
        last_class = sn;
        parts.push_back(std::move(fn));
      }
      return true;
    }
    std::string sn;
    std::string fn;
    if (!parse_name(s, sn, fn)) {
      return false;
    }
    last_class = sn;
    parts.push_back(std::move(fn));
    return true;
  }

  static std::string join_parts(const std::vector<std::string>& parts) {
    std::string out;
    for (size_t i = 0; i < parts.size(); ++i) {
      if (i > 0) out += "::";
      out += parts[i];
    }
    return out;
  }

  Ref<Type> make_named_struct(const std::vector<std::string>& parts) const {
    QualifiedName qn(parts);
    Ref<NamedTypeReference> ntr = new NamedTypeReference(StructNamedTypeClass, "", qn);
    return Type::NamedType(ntr);
  }

  Ref<Type> wrap_pointers(Ref<Type> base, const std::vector<QualStep>& ptrs) const {
    if (!base) {
      return nullptr;
    }
    // ptrs were parsed outer-to-inner; wrap inner-to-outer (reverse order).
    Ref<Type> cur = base;
    for (auto it = ptrs.rbegin(); it != ptrs.rend(); ++it) {
      BNReferenceType ref_t = (it->kind == 'R') ? ReferenceReferenceType : PointerReferenceType;
      cur = Type::PointerType(addr_size, cur, it->is_const, it->is_volatile, ref_t);
    }
    return cur;
  }

  bool parse_function_args(std::string_view& s, std::string& args_text, std::vector<FunctionParameter>& params,
                           bool& varargs) {
    args_text.clear();
    params.clear();
    varargs = false;
    if (s.empty() || s[0] == '_' || s[0] == ',') {
      return false;
    }
    bool first = true;
    while (!s.empty() && s[0] != '_' && s[0] != ',') {
      if (varargs) {
        return false;  // No parameters may follow `...`.
      }
      ParsedType pt;
      if (!parse_arg(s, pt, /*in_template=*/false)) {
        return false;
      }
      if (!first) {
        args_text += ", ";
      }
      if (pt.is_varargs) {
        varargs = true;
      } else if (pt.is_void) {
        // Standalone `v` is only legal as the sole, unqualified parameter (`Fv`).
        if (!first || pt.pre != "void" || !pt.post.empty() || (!s.empty() && s[0] != '_' && s[0] != ',')) {
          return false;
        }
      } else {
        params.emplace_back("", pt.bn_type ? pt.bn_type : Type::IntegerType(addr_size, false));
      }
      first = false;
      args_text += pt.pre;
      args_text += pt.post;
    }
    return true;
  }

  bool parse_arg(std::string_view& s, ParsedType& out, bool in_template = false) {
    if (++depth > kMaxDepth) {
      --depth;
      return false;
    }
    out = ParsedType{};

    // Negative integer template literal (valid only inside template `<...>`).
    if (in_template && !s.empty() && s[0] == '-') {
      std::string_view rest = s.substr(1);
      size_t val = 0;
      if (!parse_usize(rest, val)) {
        --depth;
        return false;
      }
      s = rest;
      out.pre = "-" + std::to_string(val);
      out.bn_type = Type::IntegerType(4, true);
      --depth;
      return true;
    }

    // Parse prefix qualifiers: P (*), R (&), C (const), V (volatile), U (unsigned), S (signed)
    std::string pre;
    std::string post;
    std::vector<QualStep> ptr_steps;
    bool cur_const = false;
    bool cur_vol = false;
    bool is_unsigned = false;
    bool is_signed = false;
    size_t qual_steps = 0;

    while (!s.empty()) {
      if (++qual_steps > kMaxDepth) {
        --depth;
        return false;
      }
      const char c = s[0];
      if (c == 'P' || c == 'R') {
        if (is_unsigned || is_signed) {
          --depth;
          return false;  // unsigned/signed cannot qualify a pointer/reference directly.
        }
        ptr_steps.push_back({c, cur_const, cur_vol});
        const char sym = (c == 'P') ? '*' : '&';
        if (pre.empty()) {
          post.insert(post.begin(), sym);
        } else {
          std::string trimmed = pre;
          while (!trimmed.empty() && trimmed.back() == ' ') trimmed.pop_back();
          post.insert(0, std::string(1, sym) + " " + trimmed);
          pre.clear();
        }
        cur_const = false;
        cur_vol = false;
      } else if (c == 'C') {
        if (cur_const) {
          --depth;
          return false;
        }
        pre += "const ";
        cur_const = true;
      } else if (c == 'V') {
        if (cur_vol) {
          --depth;
          return false;
        }
        pre += "volatile ";
        cur_vol = true;
      } else if (c == 'U') {
        if (is_unsigned || is_signed) {
          --depth;
          return false;
        }
        pre += "unsigned ";
        is_unsigned = true;
      } else if (c == 'S') {
        if (is_signed || is_unsigned) {
          --depth;
          return false;
        }
        pre += "signed ";
        is_signed = true;
      } else {
        break;
      }
      s.remove_prefix(1);
    }
    while (!post.empty() && post.back() == ' ') post.pop_back();

    if (s.empty()) {
      --depth;
      return false;
    }

    // Disambiguate integer template literal vs length-prefixed class name
    if (std::isdigit(static_cast<unsigned char>(s[0]))) {
      std::string_view probe = s;
      size_t num = 0;
      if (!parse_usize(probe, num)) {
        --depth;
        return false;
      }
      if (in_template && ptr_steps.empty() && pre.empty() && (probe.empty() || probe[0] == ',')) {
        s = probe;
        out.pre = std::to_string(num);
        out.bn_type = Type::IntegerType(4, false);
        --depth;
        return true;
      }
      if (is_unsigned || is_signed) {
        --depth;
        return false;
      }
      std::string sn;
      std::string fn;
      if (!parse_name(s, sn, fn)) {
        --depth;
        return false;
      }
      out.pre = pre + fn + post;
      Ref<Type> base = make_named_struct({fn});
      if (cur_const || cur_vol) {
        base = TypeBuilder(base).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
      }
      out.bn_type = wrap_pointers(base, ptr_steps);
      --depth;
      return true;
    }

    // Qualified class/namespace name
    if (s[0] == 'Q') {
      if (is_unsigned || is_signed) {
        --depth;
        return false;
      }
      std::string last;
      std::vector<std::string> parts;
      if (!parse_qualified_name(s, last, parts)) {
        --depth;
        return false;
      }
      out.pre = pre + join_parts(parts) + post;
      Ref<Type> base = make_named_struct(parts);
      if (cur_const || cur_vol) {
        base = TypeBuilder(base).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
      }
      out.bn_type = wrap_pointers(base, ptr_steps);
      --depth;
      return true;
    }

    // Pointer-to-member (function OR data)
    if (s[0] == 'M') {
      if (is_unsigned || is_signed) {
        --depth;
        return false;
      }
      s.remove_prefix(1);
      std::string last;
      std::vector<std::string> parts;
      if (!parse_qualified_name(s, last, parts)) {
        --depth;
        return false;
      }
      const std::string member_cls = join_parts(parts);
      if (!s.empty() && s[0] == 'F') {
        s.remove_prefix(1);
        bool const_mem = false;
        bool vol_mem = false;
        if (s.starts_with("PCvPCVv")) {
          const_mem = true;
          vol_mem = true;
          s.remove_prefix(7);
        } else if (s.starts_with("PCvPCv")) {
          const_mem = true;
          s.remove_prefix(6);
        } else if (s.starts_with("PCvPVv")) {
          vol_mem = true;
          s.remove_prefix(6);
        } else if (s.starts_with("PCvPv")) {
          s.remove_prefix(5);
        } else {
          --depth;
          return false;
        }
        std::string args_str;
        std::vector<FunctionParameter> params;
        bool varargs = false;
        if (!parse_function_args(s, args_str, params, varargs)) {
          --depth;
          return false;
        }
        if (s.empty() || s[0] != '_') {
          --depth;
          return false;
        }
        s.remove_prefix(1);
        ParsedType ret;
        if (!parse_arg(s, ret) || ret.is_varargs) {
          --depth;
          return false;
        }
        std::string qual_tail;
        if (const_mem) qual_tail += " const";
        if (vol_mem) qual_tail += " volatile";
        std::string ptmf_qual = pre;
        while (!ptmf_qual.empty() && ptmf_qual.back() == ' ') ptmf_qual.pop_back();
        const std::string ptmf_mid = ptmf_qual.empty() ? post : (" " + ptmf_qual + post);
        out.pre = ret.pre + " (" + member_cls + "::*" + ptmf_mid;
        out.post = ")(" + args_str + ")" + qual_tail + ret.post;
        // MWCC pointer-to-member-function is a 12-byte struct { int delta, vindex; void* fn; }.
        StructureBuilder sb;
        sb.AddMemberAtOffset(Type::IntegerType(4, true), "delta", 0);
        sb.AddMemberAtOffset(Type::IntegerType(4, true), "vindex", 4);
        sb.AddMemberAtOffset(Type::PointerType(addr_size, Type::VoidType()), "fn", 8);
        sb.SetWidth(12);
        Ref<Type> ptmf_t = Type::StructureType(sb.Finalize());
        if (cur_const || cur_vol) {
          ptmf_t = TypeBuilder(ptmf_t).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
        }
        out.bn_type = wrap_pointers(ptmf_t, ptr_steps);
        --depth;
        return true;
      }
      // Pointer-to-member-data: M<qual_class><type>
      ParsedType field_t;
      if (!parse_arg(s, field_t) || field_t.is_varargs || field_t.is_void) {
        --depth;
        return false;
      }
      std::string ptmd_qual = pre;
      while (!ptmd_qual.empty() && ptmd_qual.back() == ' ') ptmd_qual.pop_back();
      const std::string ptmd_mid = ptmd_qual.empty() ? post : (" " + ptmd_qual + post);
      out.pre = field_t.pre + " " + member_cls + "::*" + ptmd_mid;
      out.post = field_t.post;
      Ref<Type> ptmd_t = Type::IntegerType(addr_size, true);  // Offset into class
      if (cur_const || cur_vol) {
        ptmd_t = TypeBuilder(ptmd_t).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
      }
      out.bn_type = wrap_pointers(ptmd_t, ptr_steps);
      --depth;
      return true;
    }

    // Function pointer / reference: PF<args>_<ret> or RF<args>_<ret>
    if (s[0] == 'F') {
      if (is_unsigned || is_signed || post.empty() || (post[0] != '*' && post[0] != '&')) {
        --depth;
        return false;
      }
      const char fn_sym = post[0];
      s.remove_prefix(1);
      std::string inner_post = post.substr(1);
      while (!inner_post.empty() && inner_post[0] == ' ') inner_post.erase(inner_post.begin());
      std::string args_str;
      std::vector<FunctionParameter> params;
      bool varargs = false;
      if (!parse_function_args(s, args_str, params, varargs)) {
        --depth;
        return false;
      }
      if (s.empty() || s[0] != '_') {
        --depth;
        return false;
      }
      s.remove_prefix(1);
      ParsedType ret;
      if (!parse_arg(s, ret) || ret.is_varargs) {
        --depth;
        return false;
      }
      out.pre = ret.pre + " (" + std::string(1, fn_sym) + pre + inner_post;
      out.post = ")(" + args_str + ")" + ret.post;
      Ref<Type> ret_t = ret.bn_type ? ret.bn_type : Type::VoidType();
      Ref<Type> fn_t = Type::FunctionType(ret_t, nullptr, params, varargs);
      out.bn_type = wrap_pointers(fn_t, ptr_steps);
      --depth;
      return true;
    }

    // Array: A<count>_<elem_type>
    if (s[0] == 'A') {
      if (is_unsigned || is_signed) {
        --depth;
        return false;
      }
      s.remove_prefix(1);
      size_t count = 0;
      if (!parse_usize(s, count) || count == 0 || s.empty() || s[0] != '_') {
        --depth;
        return false;
      }
      s.remove_prefix(1);
      ParsedType elem;
      if (!parse_arg(s, elem) || elem.is_varargs || elem.is_void) {
        --depth;
        return false;
      }
      Ref<Type> elem_t = elem.bn_type ? elem.bn_type : Type::IntegerType(1, false);
      const size_t elem_w = std::max<size_t>(1, elem_t->GetWidth());
      if (count > (static_cast<size_t>(0xFFFFFFFFu) / elem_w)) {
        --depth;
        return false;  // Prevent 64-bit ArrayType width overflow.
      }
      if (cur_const || cur_vol) {
        elem_t = TypeBuilder(elem_t)
                     .SetConst(cur_const || elem_t->IsConst())
                     .SetVolatile(cur_vol || elem_t->IsVolatile())
                     .Finalize();
      }
      std::string wrapped_post = post.empty() ? "" : ("(" + post + ")");
      std::string arr_qual = pre;
      while (!arr_qual.empty() && arr_qual.back() == ' ') arr_qual.pop_back();
      if (!arr_qual.empty() && !elem.pre.empty() && (elem.pre.back() == '*' || elem.pre.back() == '&')) {
        out.pre = elem.pre + " " + arr_qual + wrapped_post;
      } else {
        out.pre = pre + elem.pre + wrapped_post;
      }
      out.post = "[" + std::to_string(count) + "]" + elem.post;
      Ref<Type> arr_t = Type::ArrayType(elem_t, count);
      if (cur_const || cur_vol) {
        arr_t = TypeBuilder(arr_t).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
      }
      out.bn_type = wrap_pointers(arr_t, ptr_steps);
      --depth;
      return true;
    }

    // Primitive types
    const char tc = s[0];
    const bool allows_sign = (tc == 'c' || tc == 's' || tc == 'i' || tc == 'l' || tc == 'x');
    if ((is_unsigned || is_signed) && !allows_sign) {
      --depth;
      return false;
    }
    const char* prim_name = nullptr;
    Ref<Type> prim_type;
    switch (tc) {
      case 'i':
        prim_name = "int";
        prim_type = Type::IntegerType(4, !is_unsigned);
        break;
      case 'b':
        prim_name = "bool";
        prim_type = Type::BoolType();
        break;
      case 'c':
        prim_name = "char";
        prim_type = Type::IntegerType(1, is_signed || !is_unsigned);
        break;
      case 's':
        prim_name = "short";
        prim_type = Type::IntegerType(2, !is_unsigned);
        break;
      case 'l':
        prim_name = "long";
        prim_type = Type::IntegerType(4, !is_unsigned);
        break;
      case 'x':
        prim_name = "long long";
        prim_type = Type::IntegerType(8, !is_unsigned);
        break;
      case 'f':
        prim_name = "float";
        prim_type = Type::FloatType(4);
        break;
      case 'd':
        prim_name = "double";
        prim_type = Type::FloatType(8);
        break;
      case 'r':
        prim_name = "long double";
        prim_type = Type::FloatType(8);
        break;
      case 'w':
        prim_name = "wchar_t";
        prim_type = Type::IntegerType(2, false);
        break;
      case 'v':
        prim_name = "void";
        prim_type = Type::VoidType();
        out.is_void = ptr_steps.empty();
        break;
      case 'e':
        if (cur_const || cur_vol || !ptr_steps.empty()) {
          --depth;
          return false;
        }
        prim_name = "...";
        out.is_varargs = true;
        break;
      default:
        --depth;
        return false;
    }
    s.remove_prefix(1);
    out.pre = pre + prim_name + post;
    if (prim_type) {
      if (cur_const || cur_vol) {
        prim_type = TypeBuilder(prim_type).SetConst(cur_const).SetVolatile(cur_vol).Finalize();
      }
      out.bn_type = wrap_pointers(prim_type, ptr_steps);
    }
    --depth;
    return true;
  }

  bool find_split_from(std::string_view s, bool special, size_t min_start, size_t& out_idx) {
    size_t start = min_start;
    if (special && start == 0 && s.starts_with("op")) {
      std::string_view rest = s.substr(2);
      ParsedType dummy;
      if (parse_arg(rest, dummy) && !dummy.is_varargs && rest.starts_with("__") && rest.size() > 2 &&
          (rest[2] == 'Q' || (rest[2] >= '1' && rest[2] <= '9'))) {
        out_idx = s.size() - rest.size();
        return true;
      }
    }
    int angle = 0;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
      if (s[i] == '<') {
        ++angle;
      } else if (s[i] == '>') {
        --angle;
        if (angle < 0) return false;
      } else if (i >= start && s[i] == '_' && s[i + 1] == '_' && angle == 0) {
        out_idx = i;
        return true;
      }
    }
    return false;
  }

  bool demangle_special(std::string_view s, const std::string& class_name, std::string& out_name, bool& is_ctor,
                        bool& is_dtor, bool& is_data_sym, Ref<Type>& out_conv_ret) {
    is_ctor = false;
    is_dtor = false;
    is_data_sym = false;
    out_conv_ret = nullptr;
    if (!class_name.empty() && s.starts_with("op") && s.size() > 2) {
      std::string_view rest = s.substr(2);
      std::string_view probe = rest;
      ParsedType pt;
      if (parse_arg(probe, pt) && !pt.is_varargs) {
        if (probe.empty()) {
          out_name = "operator " + pt.pre + pt.post;
          out_conv_ret = pt.bn_type;
          return true;
        }
        // Reject malformed conversion op with trailing uppercase garbage (e.g. `__opiGARBAGE`).
        if (probe[0] >= 'A' && probe[0] <= 'Z') {
          return false;
        }
      }
    }
    std::string op;
    std::string targs;
    if (!parse_template_args(s, op, targs)) {
      return false;
    }
    if (op == "dt") {
      if (class_name.empty()) return false;
      is_dtor = true;
      out_name = "~" + class_name + targs;
      return true;
    }
    if (op == "ct") {
      if (class_name.empty()) return false;
      is_ctor = true;
      out_name = class_name + targs;
      return true;
    }
    if (op == "vt") {
      is_data_sym = true;
      out_name = "__vtable" + targs;
      return true;
    }
    if (op == "RTTI") {
      is_data_sym = true;
      out_name = "__RTTI" + targs;
      return true;
    }
    struct OpEntry {
      const char* code;
      const char* text;
    };
    static constexpr OpEntry kOps[] = {
        {"nw", "operator new"}, {"nwa", "operator new[]"}, {"dl", "operator delete"}, {"dla", "operator delete[]"},
        {"pl", "operator+"},    {"mi", "operator-"},       {"ml", "operator*"},       {"dv", "operator/"},
        {"md", "operator%"},    {"er", "operator^"},       {"ad", "operator&"},       {"or", "operator|"},
        {"co", "operator~"},    {"nt", "operator!"},       {"as", "operator="},       {"lt", "operator<"},
        {"gt", "operator>"},    {"apl", "operator+="},     {"ami", "operator-="},     {"amu", "operator*="},
        {"adv", "operator/="},  {"amd", "operator%="},     {"aer", "operator^="},     {"aad", "operator&="},
        {"aor", "operator|="},  {"ls", "operator<<"},      {"rs", "operator>>"},      {"ars", "operator>>="},
        {"als", "operator<<="}, {"eq", "operator=="},      {"ne", "operator!="},      {"le", "operator<="},
        {"ge", "operator>="},   {"aa", "operator&&"},      {"oo", "operator||"},      {"pp", "operator++"},
        {"mm", "operator--"},   {"cm", "operator,"},       {"rm", "operator->*"},     {"rf", "operator->"},
        {"cl", "operator()"},   {"vc", "operator[]"},
    };
    for (const auto& e : kOps) {
      if (op == e.code) {
        out_name = std::string(e.text) + targs;
        return true;
      }
    }
    out_name = "__" + op + targs;
    return true;
  }

  struct FullParse {
    std::string pretty_string;
    std::vector<std::string> qname_parts;
    Ref<Type> bn_type;
  };

  bool parse_full(std::string_view orig, FullParse& out) {
    if (orig.empty() || orig.size() > 4096 || !is_ascii_str(orig)) {
      return false;
    }
    // Reject Itanium, MSVC, Rust mangled names immediately.
    if (orig.starts_with("_Z") || orig.starts_with("?") || orig.starts_with("_R")) {
      return false;
    }

    std::string_view s = orig;
    std::string static_var;
    bool is_guard = false;
    std::string thunk_suffix;
    bool is_thunk = false;

    // 1..3: Mutually exclusive prefix forms:
    //   - Virtual / Multiple-Inheritance Thunks: @<off>@<sym> or @<voff>@<off>@<sym>
    //   - Wii CW function-local statics & init guards: @GUARD@<fn>@<var> / @LOCAL@<fn>@<var>
    //   - GC CW function-local statics: <var>$localstatic<N>$<fn>
    if (s.size() >= 4 && s[0] == '@' && std::isdigit(static_cast<unsigned char>(s[1]))) {
      std::string_view probe = s.substr(1);
      size_t off1 = 0;
      if (parse_usize(probe, off1) && !probe.empty() && probe[0] == '@') {
        probe.remove_prefix(1);
        if (!probe.empty() && std::isdigit(static_cast<unsigned char>(probe[0]))) {
          size_t off2 = 0;
          std::string_view probe2 = probe;
          if (parse_usize(probe2, off2) && !probe2.empty() && probe2[0] == '@') {
            probe2.remove_prefix(1);
            thunk_suffix = " [thunk, vbase-" + std::to_string(off1) + ", this-" + std::to_string(off2) + "]";
            s = probe2;
            is_thunk = true;
          }
        }
        if (!is_thunk) {
          thunk_suffix = " [thunk, this-" + std::to_string(off1) + "]";
          s = probe;
          is_thunk = true;
        }
      }
    } else if (s.starts_with("@GUARD@") || s.starts_with("@LOCAL@")) {
      is_guard = s.starts_with("@GUARD@");
      s.remove_prefix(7);
      const size_t at = s.rfind('@');
      if (at == std::string_view::npos || at == 0 || at + 1 >= s.size()) {
        return false;
      }
      std::string_view var = s.substr(at + 1);
      static_var = is_guard ? (std::string(var) + " guard") : std::string(var);
      s = s.substr(0, at);
    } else if (const size_t first_d = s.find('$'); first_d != std::string_view::npos) {
      const size_t second_d = s.find('$', first_d + 1);
      if (second_d == std::string_view::npos || second_d + 1 >= s.size()) {
        return false;
      }
      std::string_view var = s.substr(0, first_d);
      std::string_view var_type = s.substr(first_d + 1, second_d - first_d - 1);
      if (!var_type.starts_with("localstatic")) {
        return false;
      }
      for (char ch : var_type.substr(11)) {
        if (!std::isdigit(static_cast<unsigned char>(ch))) {
          return false;
        }
      }
      if (var == "init") {
        is_guard = true;
        static_var = std::string(var_type) + " guard";
      } else if (var.empty()) {
        static_var = std::string(var_type);
      } else {
        static_var = std::string(var);
      }
      s = s.substr(second_d + 1);
    }

    bool special = false;
    if (s.starts_with("__") && !s.starts_with("___")) {
      special = true;
      s.remove_prefix(2);
    }

    auto try_parse_at = [&](size_t split_idx, FullParse& candidate) -> bool {
      depth = 0;
      std::string_view raw_fn = s.substr(0, split_idx);
      std::string_view rest = s.substr(split_idx);
      if (raw_fn.empty() || rest.size() < 2) {
        return false;
      }
      std::string fn_name;
      bool already_resolved = false;
      if (special) {
        if (raw_fn == "init") {
          std::string_view after_init = rest.substr(2);
          size_t rest_idx = 0;
          if (!after_init.empty() && !std::isdigit(static_cast<unsigned char>(after_init[0])) &&
              find_split_from(after_init, false, 0, rest_idx)) {
            while (rest_idx + 2 < after_init.size() && after_init[rest_idx + 2] == '_') {
              ++rest_idx;
            }
            std::string base;
            std::string targs;
            if (!parse_template_args(after_init.substr(0, rest_idx), base, targs)) {
              return false;
            }
            fn_name = "__init__" + base + targs;
            rest = after_init.substr(rest_idx);
            already_resolved = true;
          } else {
            fn_name = "__init";
            already_resolved = true;
          }
        } else {
          fn_name = std::string(raw_fn);
        }
      } else {
        std::string base;
        std::string targs;
        if (!parse_template_args(raw_fn, base, targs)) {
          return false;
        }
        fn_name = base + targs;
      }
      if (fn_name.empty() || rest.size() < 2) {
        return false;
      }
      std::string_view tail = rest.substr(2);

      std::string last_class;
      std::vector<std::string> class_parts;
      if (!tail.starts_with("F")) {
        if (!parse_qualified_name(tail, last_class, class_parts)) {
          return false;
        }
      }

      bool is_ctor = false;
      bool is_dtor = false;
      bool is_data_sym = false;
      Ref<Type> conv_ret;
      if (special && !already_resolved) {
        std::string resolved;
        if (!demangle_special(fn_name, last_class, resolved, is_ctor, is_dtor, is_data_sym, conv_ret)) {
          return false;
        }
        fn_name = std::move(resolved);
      }

      bool is_const = false;
      bool is_volatile = false;
      if (!tail.empty() && tail[0] == 'C') {
        is_const = true;
        tail.remove_prefix(1);
      }
      if (!tail.empty() && tail[0] == 'V') {
        is_volatile = true;
        tail.remove_prefix(1);
      }

      bool is_func = false;
      std::string args_str;
      std::vector<FunctionParameter> params;
      bool varargs = false;
      if (!tail.empty() && tail[0] == 'F') {
        is_func = true;
        tail.remove_prefix(1);
        if (!parse_function_args(tail, args_str, params, varargs)) {
          return false;
        }
      }

      bool has_ret = false;
      ParsedType ret_t;
      if (!tail.empty() && tail[0] == '_') {
        has_ret = true;
        tail.remove_prefix(1);
        if (!parse_arg(tail, ret_t) || ret_t.is_varargs) {
          return false;
        }
      }

      if (!tail.empty()) {
        return false;
      }
      if (!is_func && (is_const || is_volatile || has_ret)) {
        return false;
      }
      if (class_parts.empty() && !is_func) {
        return false;
      }

      std::string pretty = fn_name;
      if (is_func) {
        pretty += "(";
        if (args_str != "void") {
          pretty += args_str;
        }
        pretty += ")";
      }
      if (is_const) {
        pretty += " const";
      }
      if (is_volatile) {
        pretty += " volatile";
      }
      if (!class_parts.empty()) {
        pretty = join_parts(class_parts) + "::" + pretty;
      }
      if (has_ret && !ret_t.pre.empty()) {
        pretty = ret_t.pre + " " + pretty + ret_t.post;
      }
      if (!static_var.empty()) {
        pretty += "::" + static_var;
      }
      if (is_thunk) {
        pretty += thunk_suffix;
      }
      candidate.pretty_string = std::move(pretty);

      candidate.qname_parts = class_parts;
      candidate.qname_parts.push_back(is_thunk ? (fn_name + thunk_suffix) : fn_name);
      if (!static_var.empty()) {
        candidate.qname_parts.push_back(static_var);
      }

      if (!static_var.empty()) {
        candidate.bn_type = is_guard ? Type::BoolType() : nullptr;
      } else if (is_data_sym || !is_func) {
        candidate.bn_type = nullptr;
      } else {
        const bool guaranteed_this =
            !class_parts.empty() && (is_const || is_volatile || is_ctor || is_dtor || is_thunk || conv_ret != nullptr);
        if (!class_parts.empty() && !guaranteed_this) {
          candidate.bn_type = nullptr;
        } else {
          Ref<Type> cls_ptr;
          if (guaranteed_this) {
            Ref<Type> cls_t = make_named_struct(class_parts);
            if (is_const || is_volatile) {
              cls_t = TypeBuilder(cls_t).SetConst(is_const).SetVolatile(is_volatile).Finalize();
            }
            cls_ptr = Type::PointerType(addr_size, cls_t);
            params.insert(params.begin(), FunctionParameter("this", cls_ptr));
            if (is_dtor) {
              // CodeWarrior PPC EABI destructors always take a hidden `int` delete-flag parameter in r4.
              params.emplace_back("flags", Type::IntegerType(4, true));
            }
          }
          Confidence<Ref<Type>> ret_conf(Type::VoidType(), 0);
          if (has_ret && ret_t.bn_type) {
            ret_conf = Confidence<Ref<Type>>(ret_t.bn_type, BN_FULL_CONFIDENCE);
          } else if (conv_ret) {
            ret_conf = Confidence<Ref<Type>>(conv_ret, BN_FULL_CONFIDENCE);
          } else if (is_ctor && cls_ptr) {
            // MWCC PPC EABI constructors return `this` in r3.
            ret_conf = Confidence<Ref<Type>>(cls_ptr, BN_FULL_CONFIDENCE);
          }
          candidate.bn_type = Type::FunctionType(ret_conf, nullptr, params, varargs);
        }
      }
      return true;
    };

    // Try every `__` split boundary (supports identifiers containing `__`, e.g., `my__func__4CFooFv`).
    size_t search_from = 0;
    for (int tries = 0; tries < 16; ++tries) {
      size_t split_idx = 0;
      if (!find_split_from(s, special, search_from, split_idx)) {
        break;
      }
      size_t adj_idx = split_idx;
      while (adj_idx + 2 < s.size() && s[adj_idx + 2] == '_') {
        ++adj_idx;
      }
      FullParse cand;
      if (try_parse_at(adj_idx, cand)) {
        out = std::move(cand);
        return true;
      }
      search_from = adj_idx + 2;
      if (search_from >= s.size()) break;
    }
    return false;
  }
};

}  // namespace

std::optional<std::string> demangle_cw_string(std::string_view mangled) {
  Parser p;
  Parser::FullParse out;
  if (!p.parse_full(mangled, out)) {
    return std::nullopt;
  }
  return out.pretty_string;
}

CodeWarriorDemangler::CodeWarriorDemangler() : Demangler("CodeWarrior") {}

bool CodeWarriorDemangler::IsMangledString(const std::string& mangledName) {
  if (mangledName.size() < 4 || !is_ascii_str(mangledName)) {
    return false;
  }
  // Strictly reject Itanium, MSVC, Rust, and plain runtime/C symbols.
  if (mangledName.starts_with("_Z") || mangledName.starts_with("?") || mangledName.starts_with("_R")) {
    return false;
  }
  std::string_view check = mangledName;
  if (check.starts_with("@LOCAL@") || check.starts_with("@GUARD@")) {
    check.remove_prefix(7);
    const size_t at = check.rfind('@');
    if (at == std::string_view::npos || at == 0 || at + 1 >= check.size()) {
      return false;
    }
    check = check.substr(0, at);
  } else if (check[0] == '@' && std::isdigit(static_cast<unsigned char>(check[1]))) {
    size_t i = 1;
    while (i < check.size() && std::isdigit(static_cast<unsigned char>(check[i]))) ++i;
    if (i >= check.size() || check[i] != '@' || i + 1 >= check.size()) {
      return false;
    }
    check.remove_prefix(i + 1);
    if (!check.empty() && std::isdigit(static_cast<unsigned char>(check[0]))) {
      size_t j = 0;
      while (j < check.size() && std::isdigit(static_cast<unsigned char>(check[j]))) ++j;
      if (j < check.size() && check[j] == '@' && j + 1 < check.size()) {
        check.remove_prefix(j + 1);
      }
    }
  }
  // Must contain "__" followed by a valid CW qualification/function starter ('F', 'Q', or '1'..'9').
  size_t search_from = check.starts_with("__") ? 2 : 0;
  while (true) {
    const size_t pos = check.find("__", search_from);
    if (pos == std::string_view::npos) {
      return false;
    }
    size_t after = pos + 2;
    while (after < check.size() && check[after] == '_') {
      ++after;
    }
    if (after >= check.size()) {
      return false;
    }
    const char next = check[after];
    if (next == 'F' || next == 'Q' || (next >= '1' && next <= '9')) {
      return true;
    }
    search_from = after;
  }
}

std::optional<Demangler::Result> CodeWarriorDemangler::Demangle(const std::string& mangledName, const Config& config) {
  Parser p;
  if (config.platform) {
    p.addr_size = config.platform->GetAddressSize();
  }
  Parser::FullParse parsed;
  if (!p.parse_full(mangledName, parsed)) {
    return std::nullopt;
  }
  Demangler::Result res;
  res.name = QualifiedName(parsed.qname_parts);
  res.type = parsed.bn_type;
  return res;
}

void register_cw_demangler() {
  // BN Demangler::Register does NOT take ownership or AddRef; leak-by-design static singleton.
  static auto* demangler = new CodeWarriorDemangler();
  Demangler::Register(demangler);
}

}  // namespace wii::demangle
