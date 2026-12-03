import sys
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

app_filter = sys.argv[1]
press = len(sys.argv) > 2 and sys.argv[2] == "press"
found = {}


def walk(node, depth):
    role = node.get_role_name()
    name = node.get_name() or ""
    actions = []
    action = node.get_action_iface()
    if action:
        actions = [Atspi.Action.get_action_name(action, i) for i in range(action.get_n_actions())]
    states = node.get_state_set()
    flags = [s for s, t in (("focusable", Atspi.StateType.FOCUSABLE), ("focused", Atspi.StateType.FOCUSED), ("editable", Atspi.StateType.EDITABLE)) if states.contains(t)]
    print("  " * depth + f"[{role}] {name!r}" + (f" actions={actions}" if actions else "") + (" " + " ".join(flags) if flags else ""))
    found.setdefault((role, name), node)
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            walk(child, depth + 1)


desktop = Atspi.get_desktop(0)
apps = [desktop.get_child_at_index(i) for i in range(desktop.get_child_count())]
print("registered_apps", [a.get_name() for a in apps if a is not None])
for app in apps:
    if app is not None and app_filter in (app.get_name() or ""):
        walk(app, 0)
field = found.get(("password text", "Master password"))
if field:
    print("password field interfaces", field.get_interfaces())
    text = field.get_text_iface()
    if text:
        count = Atspi.Text.get_character_count(text)
        content = Atspi.Text.get_text(text, 0, count)
        print("password field text: chars", count, "distinct", sorted(set(content)), "equals_typed", content == "spike-pass-4821")
if press:
    button = found.get(("button", "Unlock"))
    print("press Unlock", button.get_action_iface().do_action(0) if button else "not found")
