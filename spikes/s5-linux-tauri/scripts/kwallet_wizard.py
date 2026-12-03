import time
import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi


def nodes(node):
    yield node
    for i in range(node.get_child_count()):
        child = node.get_child_at_index(i)
        if child is not None:
            yield from nodes(child)


def find(role, name=None):
    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app is None:
            continue
        for node in nodes(app):
            if node.get_role_name() == role and (name is None or (node.get_name() or "") == name):
                yield node


def act(role, name):
    node = next(find(role, name), None)
    print("act", role, name, Atspi.Action.do_action(node.get_action_iface(), 0) if node else "missing", flush=True)
    time.sleep(1)


desktop = Atspi.get_desktop(0)
print("apps", [desktop.get_child_at_index(i).get_name() for i in range(desktop.get_child_count())], flush=True)
act("radio button", "Blowfish encryption")
act("push button", "Next >")
fields = list(find("password text"))
print("password fields", len(fields), flush=True)
for field in fields:
    print("set", Atspi.EditableText.set_text_contents(field.get_editable_text_iface(), "scratch-wallet-pass"), flush=True)
time.sleep(1)
act("push button", "Finish")
