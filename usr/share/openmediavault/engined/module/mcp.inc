<?php
/**
 * This file is part of openmediavault-mcp.
 *
 * @license   MIT, see /usr/share/doc/openmediavault-mcp/copyright
 * @copyright Copyright (c) 2026 openmediavault-mcp contributors
 */

/**
 * Lists the MCP server under Services on the dashboard.
 */
class OMVModuleMcp extends \OMV\Engine\Module\ModuleAbstract implements
    \OMV\Engine\Module\IServiceStatus
{
    public function getName()
    {
        return "mcp";
    }

    public function getStatus()
    {
        $settings = \OMV\Config\Database::getInstance()->getAssoc("conf.service.mcp.settings");
        $running = true;
        foreach (["omv-mcp", "omv-mcp-helper"] as $unit) {
            $systemCtl = new \OMV\System\SystemCtl($unit);
            $running = $running && $systemCtl->isActive();
        }
        return [
            "name" => $this->getName(),
            "title" => gettext("MCP Server"),
            "enabled" => $settings["enable"],
            "running" => $running && $settings["enable"]
        ];
    }
}
