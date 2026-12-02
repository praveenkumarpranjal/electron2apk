# Opt-in touch layer requirements

Add independent feature controls under `build --touch`. Use one injected shadow-DOM overlay and the existing WebMessageChannel.

## Requirement 1

### 1.1

WHEN touch menus are enabled and a menu is installed or popped up, the overlay SHALL display its labels, IDs, states, submenus, accelerators, and roles and SHALL route selection to the corresponding enabled item.

### 1.2

WHEN a supported accelerator is present in a menu or registration, the touch layer SHALL normalize it and bind it to the matching command.

### 1.3

WHEN an eligible touch remains within the movement tolerance for approximately 450 ms, the layer SHALL dispatch one context-menu gesture and one allow-listed haptic request.

### 1.4

WHEN Android Back is pressed, the layer SHALL close the topmost supported modal, otherwise go back in history, otherwise apply the double-back exit rule.

### 1.5

WHILE a touch feature is disabled, the package SHALL omit its overlay behavior and SHALL preserve the app's native mobile interaction.
