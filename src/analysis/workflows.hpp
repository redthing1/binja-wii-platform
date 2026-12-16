#pragma once

namespace BinaryNinja {
class Workflow;
}

namespace wii::analysis {

// Register all GameCube / Wii function & module workflow activities.
bool register_workflows();

// Individual workflow registrations (called by register_workflows).
bool register_savegpr_activity(BinaryNinja::Workflow* fn_wf);
bool register_gqr_activity(BinaryNinja::Workflow* fn_wf);
bool register_switch_activity(BinaryNinja::Workflow* fn_wf);
bool register_module_activities(BinaryNinja::Workflow* mod_wf);

}  // namespace wii::analysis
