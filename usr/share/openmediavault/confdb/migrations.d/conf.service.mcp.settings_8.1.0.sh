#!/bin/sh
# This file is part of openmediavault-mcp.
#
# @license   MIT, see /usr/share/doc/openmediavault-mcp/copyright
# @copyright Copyright (c) 2026 openmediavault-mcp contributors

set -e

. /usr/share/openmediavault/scripts/helper-functions

omv_config_add_key "/config/services/mcp/settings" "trashdays" "30"

exit 0
