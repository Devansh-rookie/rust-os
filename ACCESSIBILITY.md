# Accessibility

We want Ferrite to be usable by as many people as possible. It is an early-stage OS and is **not accessible to many people yet**. This page says what works, what doesn't, and how to tell us about a problem.

## What works today

- Switching between open windows with Alt-Tab, and closing popups with Escape
- Moving between fields on the login screen with Tab
- Typing and saving in Text Editor (Ctrl+S) from the keyboard
- A text-only session on the serial console (boot with `ferrite.login=1`), without the graphical desktop
- Turning off the blinking text cursor in Settings
- Automatic 2x rendering on high-resolution displays

## Known limitations

- No screen reader or accessibility API
- Opening apps from the dock and much of the desktop need a mouse
- No text size, zoom or high-contrast settings
- No reduced-motion, color filter or captions support
- US keyboard layout only, and no on-screen keyboard
- English only. Characters outside Latin draw as boxes
- No audio output

Some of this is on the roadmap, such as keyboard layouts and fonts for other scripts in [#96](https://github.com/Himasnhu-AT/ferriteos/issues/96). Screen reader support, zoom and translations are planned for after the public beta.

## Supported environment

Ferrite currently runs in QEMU on aarch64. Accessibility features of the host system, such as screen zoom, can be used on the QEMU window, but a host screen reader cannot read what is inside it.

## Report a barrier

[Open an issue](https://github.com/Himasnhu-AT/ferriteos/issues/new) with the `accessibility` label. Tell us what you were trying to do, what got in the way, and any assistive technology you use. You don't need to know how to fix it.

New UI work should not add new barriers: if something can be clicked, it should also be reachable from the keyboard.
