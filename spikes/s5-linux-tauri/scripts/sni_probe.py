import sys
import time
from gi.repository import Gio, GLib

pid = int(sys.argv[1])
bus = Gio.bus_get_sync(Gio.BusType.SESSION)


def call(name, path, iface, method, args=None):
    return bus.call_sync(name, path, iface, method, args, None, Gio.DBusCallFlags.NONE, 5000, None).unpack()


def prop(name, path, iface, key):
    return call(name, path, "org.freedesktop.DBus.Properties", "Get", GLib.Variant("(ss)", (iface, key)))[0]


items = prop("org.kde.StatusNotifierWatcher", "/StatusNotifierWatcher", "org.kde.StatusNotifierWatcher", "RegisteredStatusNotifierItems")
mine = []
for entry in items:
    name, _, path = entry.partition("/")
    owner = call("org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "GetConnectionUnixProcessID", GLib.Variant("(s)", (name,)))[0]
    if owner == pid:
        mine.append((name, "/" + path))
print("watcher_items", len(items), "app_items", len(mine))
name, path = mine[0]
print("item", name, path)
props = call(name, path, "org.freedesktop.DBus.Properties", "GetAll", GLib.Variant("(s)", ("org.kde.StatusNotifierItem",)))[0]
for key in ["Id", "Category", "Status", "Title", "IconName", "ItemIsMenu", "Menu"]:
    print("prop", key, repr(props.get(key)))
menu = props["Menu"]
root = call(name, menu, "com.canonical.dbusmenu", "GetLayout", GLib.Variant("(iias)", (0, -1, ["label"])))[1]
entries = [(child[0], child[1].get("label")) for child in root[2]]
print("menu", entries)
lock = next(i for i, label in entries if label == "Lock")
call(name, menu, "com.canonical.dbusmenu", "Event", GLib.Variant("(isvu)", (lock, "clicked", GLib.Variant("i", 0), 0)))
time.sleep(1)
print("clicked Lock id", lock)
