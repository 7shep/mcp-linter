#!/bin/bash
# Claude Code for the note study: no CLAUDE.md or memory files from this computer, and no
# updates partway through. Set CLAUDE_BIN to one exact version for the whole study.
export DISABLE_AUTOUPDATER=1 CLAUDE_CODE_DISABLE_CLAUDE_MDS=1 CLAUDE_CODE_DISABLE_AUTO_MEMORY=1
exec "${CLAUDE_BIN:-claude}" "$@"
