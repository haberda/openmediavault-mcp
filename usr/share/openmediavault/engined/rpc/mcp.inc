<?php
/**
 * This file is part of openmediavault-mcp.
 *
 * @license   MIT, see /usr/share/doc/openmediavault-mcp/copyright
 * @copyright Copyright (c) 2026 openmediavault-mcp contributors
 */

/**
 * Settings, folders, access keys and batches of the MCP server. Everything
 * else is done by /usr/sbin/omv-mcp, which reads the settings for every
 * request, so there is nothing to apply.
 */
class OMVRpcServiceMcp extends \OMV\Rpc\ServiceAbstract
{
    const TOOL = "/usr/sbin/omv-mcp";
    const SETTINGS = "conf.service.mcp.settings";
    const FOLDER = "conf.service.mcp.folder";
    const TOKEN = "conf.service.mcp.token";

    public function getName()
    {
        return "Mcp";
    }

    public function initialize()
    {
        foreach (["getSettings", "setSettings", "getFolderList", "getFolder", "setFolder", "deleteFolder",
            "getTokenList", "getToken", "setToken", "deleteToken", "newKey", "getBatchList", "getBatch",
            "runBatch", "undoBatch", "rejectBatch", "emptyBatch", "getActivity"] as $method) {
            $this->registerMethod($method);
        }
    }

    private function check($context, $params = null, $model = null)
    {
        $this->validateMethodContext($context, ["role" => OMV_ROLE_ADMINISTRATOR]);
        if (!is_null($model)) {
            $this->validateMethodParams($params, $model);
        }
    }

    private function db()
    {
        return \OMV\Config\Database::getInstance();
    }

    private function filter($rows, $params)
    {
        return $this->applyFilter($rows, $params["start"], $params["limit"],
            $params["sortfield"] ?? null, $params["sortdir"] ?? null, $params["search"] ?? null);
    }

    private function command(...$args)
    {
        return new \OMV\System\Process(self::TOOL, array_map(fn($arg) => escapeshellarg(strval($arg)), $args));
    }

    /**
     * Run the tool and return what it prints. Its errors are meant for the
     * user, so they are shown without the command line.
     */
    private function tool(...$args)
    {
        $cmd = $this->command(...$args);
        $cmd->setRedirect2toFile($file = tempnam(sys_get_temp_dir(), "mcp"));
        try {
            $cmd->setQuiet(true);
            $cmd->execute($output, $exitStatus);
            if (0 !== $exitStatus) {
                $lines = explode("\n", trim(file_get_contents($file)));
                throw new \OMV\Exception("%s", end($lines) ?: "The command failed.");
            }
        } finally {
            unlink($file);
        }
        return implode("\n", $output);
    }

    public function getSettings($params, $context)
    {
        $this->check($context);
        return $this->db()->getAssoc(self::SETTINGS);
    }

    public function setSettings($params, $context)
    {
        $this->check($context, $params, "rpc.mcp.setsettings");
        if ("" !== $params["username"]) {
            $user = posix_getpwnam($params["username"]);
            if (false === $user || $user["uid"] < 1000) {
                throw new \OMV\Exception("'%s' is not an ordinary user.", $params["username"]);
            }
        }
        $object = $this->db()->get(self::SETTINGS);
        $object->setAssoc($params);
        $this->db()->set($object);
        return $object->getAssoc();
    }

    public function getFolderList($params, $context)
    {
        $this->check($context, $params, "rpc.common.getlist");
        $rows = $this->db()->getAssoc(self::FOLDER);
        foreach ($rows as &$row) {
            $filter = ["operator" => "stringEquals", "arg0" => "uuid", "arg1" => $row["sharedfolderref"]];
            $shares = $this->db()->getByFilter("conf.system.sharedfolder", $filter);
            $row["name"] = $shares ? $shares[0]->get("name") : "(deleted)";
        }
        return $this->filter($rows, $params);
    }

    public function getFolder($params, $context)
    {
        $this->check($context, $params, "rpc.common.objectuuid");
        return $this->db()->getAssoc(self::FOLDER, $params["uuid"]);
    }

    public function setFolder($params, $context)
    {
        $this->check($context, $params, "rpc.mcp.setfolder");
        foreach ($this->db()->getAssoc(self::FOLDER) as $other) {
            if ($other["sharedfolderref"] === $params["sharedfolderref"] && $other["uuid"] !== $params["uuid"]) {
                throw new \OMV\Exception("This shared folder is in the list already.");
            }
        }
        $params["auto"] = $params["auto"] && in_array($params["level"], ["organize", "delete"]);
        $object = new \OMV\Config\ConfigObject(self::FOLDER);
        $object->setAssoc($params);
        $this->db()->set($object);
        return $object->getAssoc();
    }

    private function remove($model, $params, $context)
    {
        $this->check($context, $params, "rpc.common.objectuuid");
        $object = $this->db()->get($model, $params["uuid"]);
        $this->db()->delete($object);
    }

    public function deleteFolder($params, $context)
    {
        $this->remove(self::FOLDER, $params, $context);
    }

    /**
     * Without the hash, which nobody needs to see.
     */
    private function visible($token)
    {
        $expired = "" !== $token["expires"] && date("Y-m-d") > $token["expires"];
        $token["state"] = "" === $token["hash"] ? "nokey" : ($expired ? "expired" : "active");
        unset($token["hash"]);
        return $token;
    }

    public function getTokenList($params, $context)
    {
        $this->check($context, $params, "rpc.common.getlist");
        return $this->filter(array_map(fn($t) => $this->visible($t), $this->db()->getAssoc(self::TOKEN)), $params);
    }

    public function getToken($params, $context)
    {
        $this->check($context, $params, "rpc.common.objectuuid");
        return $this->visible($this->db()->getAssoc(self::TOKEN, $params["uuid"]));
    }

    public function setToken($params, $context)
    {
        $this->check($context, $params, "rpc.mcp.settoken");
        $hash = "";
        foreach ($this->db()->getAssoc(self::TOKEN) as $other) {
            if ($other["uuid"] === $params["uuid"]) {
                $hash = $other["hash"];
            } elseif ($other["name"] === $params["name"]) {
                throw new \OMV\Exception("There is an access key with this name already.");
            }
        }
        $object = new \OMV\Config\ConfigObject(self::TOKEN);
        $object->setAssoc(array_merge($params, ["hash" => $hash]));
        $this->db()->set($object);
        return $this->visible($object->getAssoc());
    }

    public function deleteToken($params, $context)
    {
        $this->remove(self::TOKEN, $params, $context);
    }

    /**
     * Make a key and show it once, with what to enter in the apps. Only its
     * hash is kept.
     */
    public function newKey($params, $context)
    {
        $this->check($context, $params, "rpc.common.objectuuid");
        $object = $this->db()->get(self::TOKEN, $params["uuid"]);
        $settings = $this->db()->getAssoc(self::SETTINGS);
        $web = $this->db()->getAssoc("conf.webadmin");
        $key = "omv_" . rtrim(strtr(base64_encode(random_bytes(32)), "+/", "-_"), "=");
        $object->set("hash", hash("sha256", $key));
        $this->db()->set($object);
        $ssl = $web["enablessl"];
        $port = $ssl ? $web["sslport"] : $web["port"];
        $url = sprintf("%s://%s%s/mcp", $ssl ? "https" : "http", \OMV\System\Net\Dns::getFqdn(),
            $port === ($ssl ? 443 : 80) ? "" : ":" . $port);
        $server = ["url" => $url, "headers" => ["Authorization" => "Bearer " . $key]];
        $text = "The access key is shown only this once:\n\n" . $key .
            "\n\nStrata: open Models, your model, Expert settings, Add tool server, and use:\n\n" .
            json_encode(["nas" => $server], JSON_UNESCAPED_SLASHES | JSON_PRETTY_PRINT) .
            "\n\nClaude Code:\n\nclaude mcp add --scope user --transport http nas " . $url .
            " --header \"Authorization: Bearer " . $key . "\"\n\n" .
            "If the name of the NAS is not found, use its IP address in the link. If the certificate of the NAS " .
            "is one it made itself, add it to the trusted certificates of that computer first.\n";
        if (!$ssl) {
            $text .= $settings["allowhttp"]
                ? "\nWarning: without https, others in your network could read the key and your files.\n"
                : "\nThis will not work yet: turn on SSL under System > Workbench first.\n";
        }
        if (!$settings["enable"]) {
            $text .= "\nThe MCP server is still turned off, see Settings.\n";
        }
        return $this->execBgProc(function ($bgStatusFilename, $bgOutputFilename) use ($text) {
            $this->writeBgProcOutput($bgOutputFilename, $text);
            return $text;
        });
    }

    public function getBatchList($params, $context)
    {
        $this->check($context, $params, "rpc.common.getlist");
        return $this->filter(json_decode($this->tool("batches"), true, 512, JSON_THROW_ON_ERROR), $params);
    }

    public function getBatch($params, $context)
    {
        $this->check($context, $params, "rpc.mcp.batch");
        return $this->tool("details", $params["id"]);
    }

    private function work($action, $params, $context)
    {
        $this->check($context, $params, "rpc.mcp.batch");
        return $this->execBgProc(function ($bgStatusFilename, $bgOutputFilename) use ($action, $params) {
            $cmd = $this->command($action, $params["id"]);
            $cmd->setRedirect2to1();
            if (0 !== $this->exec($cmd, $output, $bgOutputFilename)) {
                throw new \OMV\Exception("%s", trim(strval(end($output))) ?: "The command failed.");
            }
            return $output;
        });
    }

    public function runBatch($params, $context)
    {
        return $this->work("run", $params, $context);
    }

    public function undoBatch($params, $context)
    {
        return $this->work("undo", $params, $context);
    }

    /**
     * Delete for good what this batch put into the trash.
     */
    public function emptyBatch($params, $context)
    {
        return $this->work("empty", $params, $context);
    }

    public function rejectBatch($params, $context)
    {
        $this->check($context, $params, "rpc.mcp.batch");
        $this->tool("reject", $params["id"]);
    }

    public function getActivity($params, $context)
    {
        $this->check($context, $params, "rpc.common.getlist");
        return $this->filter(json_decode($this->tool("activity"), true, 512, JSON_THROW_ON_ERROR), $params);
    }
}
