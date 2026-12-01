# rex-extrakto

An idiomatic [Rex](https://www.superlogical.com/rex) plugin for fast, fuzzy terminal text extraction and copying, inspired by [laktak/extrakto](https://github.com/laktak/extrakto).

Extract URLs, file paths, words, quotes, Git hashes, IP addresses, and lines from your Rex terminal panes into an interactive `fzf` popup layer without touching your mouse.

## Features

- **Floating Popup Layer:** Uses Rex's native `rex.session.new_layer` to overlay an interactive `fzf` window directly over your active pane.
- **Dynamic Filter Switching (`ctrl-f`):** Cycle through `all`, `path`, `url`, `osc8`, `word`, `line`, `quote` without leaving the prompt.
- **OSC 8 Hyperlinks:** Dedicated `osc8` filter extracts embedded terminal hyperlinks. Displays the visible preview text alongside the target URL; selecting, copying, opening, or editing acts directly on the target URL (with line numbers parsed for `open-in-editor`).
- **Dynamic Grab Area Switching (`ctrl+←` / `ctrl+→` / `ctrl-g`):** Toggle between `recent` (last 120 lines), `full` (entire scrollback), and `window` (all terminal panes in current window).
- **Multi-Selection:** Select multiple items with `Tab` / `Shift-Tab`.
- **Action Shortcuts:**
  - `Enter`: Copy selection to macOS clipboard (`pbcopy` locally, OSC 52 relay on remote hosts).
  - `Tab`: Insert selection directly into the active Rex pane (`rex send`).
  - `Ctrl-O`: Open URL in browser or path in system viewer (`open` locally, `rex open` on remote hosts).
  - `Ctrl-E`: Open path with `open-in-editor`.
  - `Esc` / `Ctrl-C`: Cancel and close popup.
- **Custom Filters:** Automatically loads definitions from `~/.config/extrakto/extrakto.conf` or `~/.config/rex/extrakto.conf`.

## Installation

### Using Amber (Rex Plugin Manager)

Add to your `~/.config/rex/init.lua`:

```lua
amber.setup({
  plugins = {
    {
      "iloveitaly/rex-extrakto",
      opts = {
        key = "ctrl+h>f",                 -- Default trigger: Ctrl+H, then F
        filter = "all",                   -- Initial filter: all, path, url, word, line
        grab = "recent",                  -- Initial grab: recent, full, window
        bounds = { 0.1, 0.15, 0.8, 0.7 }, -- Floating modal bounds [x, y, w, h]
      },
    },
  },
})
```

Then install and reload:
```sh
rex config reload && rex do amber_install && rex config reload
```

### Manual Installation

Clone into `~/.config/rex/plugins/rex-extrakto`:

```sh
git clone https://github.com/iloveitaly/rex-extrakto.git ~/.config/rex/plugins/rex-extrakto
```

In `~/.config/rex/init.lua`:

```lua
-- If using the auto-loader in init.lua, it is loaded automatically.
-- Or configure explicitly:
local extrakto = require("rex-extrakto")
extrakto.setup({
  key = "ctrl+h>f",                  -- Default trigger sequence: Ctrl+H, then F
  filter = "all",                    -- Initial filter: all, path, url, word, line
  grab = "recent",                   -- Initial grab: recent, full, window
  bounds = { 0.1, 0.15, 0.8, 0.7 },  -- Floating modal bounds [x, y, w, h]
})
```

Reload config:
```sh
rex config reload
```

## Available Actions

* `extrakto`: Opens the extractor with default/declared settings.
* `extrakto_osc8`: Opens directly filtered to OSC 8 hyperlinks (default: `ctrl+h>o`).
* `extrakto_url`: Opens directly filtered to URLs (default: `ctrl+h>u`).
* `extrakto_path`: Opens directly filtered to file paths.
* `extrakto_word`: Opens directly filtered to words.
* `extrakto_line`: Opens directly filtered to lines.
