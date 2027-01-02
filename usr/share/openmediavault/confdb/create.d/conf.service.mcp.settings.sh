#!/bin/sh
# This file is part of openmediavault-mcp.
#
# @license   MIT, see /usr/share/doc/openmediavault-mcp/copyright
# @copyright Copyright (c) 2026 openmediavault-mcp contributors

set -e

. /usr/share/openmediavault/scripts/helper-functions

if ! omv_config_exists "/config/services/mcp"; then
    omv_config_add_node "/config/services" "mcp"
    # A node of its own: OMV can not save an object that also contains lists.
    omv_config_add_node "/config/services/mcp" "settings"
    omv_config_add_key "/config/services/mcp/settings" "enable" "0"
    omv_config_add_key "/config/services/mcp/settings" "username" ""
    omv_config_add_key "/config/services/mcp/settings" "allowhttp" "0"
    omv_config_add_key "/config/services/mcp/settings" "tailscale" "0"
    omv_config_add_key "/config/services/mcp/settings" "logs" "0"
    omv_config_add_key "/config/services/mcp/settings" "trashdays" "30"
    omv_config_add_node "/config/services/mcp" "folders"
    omv_config_add_node "/config/services/mcp" "tokens"
fi

exit 0
