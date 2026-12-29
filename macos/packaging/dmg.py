import os
app = defines["app"]
files = [app]
symlinks = {"Applications": "/Applications"}
icon = app + "/Contents/Resources/App.icns"
background = "install.tiff"
window_rect = ((180, 170), (640, 360))
icon_locations = {os.path.basename(app): (152, 181), "Applications": (488, 181)}
icon_size = 108
text_size = 14
format = "UDZO"
