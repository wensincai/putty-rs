# dmgbuild settings for putty-rs drag-to-install dmg.
# Consumed by `dmgbuild -s dmgbuild_settings.py "putty-rs X.Y" out.dmg`
# with variables injected by finalize-dmg.sh via DMG_* environment variables.

import os

# Injected by finalize-dmg.sh
stage = os.environ["DMG_STAGE"]
version = os.environ.get("DMG_VERSION", "0.1.0")
background = os.environ["DMG_BACKGROUND"]

# dmgbuild: files = { "name in dmg": "source path" }
files = [
    os.path.join(stage, "putty-rs.app"),
    os.path.join(stage, "Extras"),
]

# Symlinks shown in the Finder window.
symlinks = {"Applications": "/Applications"}

# Where each icon sits in the 720x420 window (dmgbuild uses top-left origin).
icon_locations = {
    "putty-rs.app": (155, 180),
    "Applications": (555, 180),
    "Extras":       (355, 330),
}

show_status_bar = False
show_tab_view = False
show_toolbar = False
show_pathbar = False
show_sidebar = False
sidebar_width = 180

window_rect = ((100, 100), (820, 520))

# Icon-view options mirrored from what Finder would write into .DS_Store.
view = "icon-view"
icon_size = 112
text_size = 13
label_bottoms_up = False

# Background picture. For icon view dmgbuild handles the alignment itself.
background = background

# Hidden helper items (still present inside the dmg).
# dmgbuild has no direct "hidden" flag; .background starts with a dot so the
# Finder hides it automatically.
