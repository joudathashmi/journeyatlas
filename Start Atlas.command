#!/bin/bash
# Double-click this file on a Mac to run the Sector Journey Atlas on this computer.
cd "$(dirname "$0")" || exit 1
export PATH="/opt/homebrew/bin:/usr/local/bin:$HOME/.homebrew/bin:$PATH"
[ -s "$HOME/.nvm/nvm.sh" ] && . "$HOME/.nvm/nvm.sh" >/dev/null 2>&1
if ! command -v node >/dev/null 2>&1; then
  echo "Node.js is not installed. Install it from https://nodejs.org (version 20 or later), then double-click this file again."
  read -r -p "Press Enter to close." _; exit 1
fi
echo "Node $(node -v)"
if [ ! -d node_modules/embedded-postgres ]; then echo "First run: installing (a few minutes, needs internet)."; npm install || { read -r -p "Install failed. Press Enter to close." _; exit 1; }; fi
( sleep 20; open "http://localhost:${PORT:-8080}" ) &
npm run local
read -r -p "The atlas has stopped. Press Enter to close." _
