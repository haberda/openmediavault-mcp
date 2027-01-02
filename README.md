# openmediavault-mcp

An MCP server for openmediavault 8. AI apps in your local network, such as [Strata](https://github.com/Niko1221/Strata)
with a local model or Claude Code, can organize the files of your NAS and read its status.

- **Files**: list, read, move and rename, in the shared folders you choose. Nothing is ever overwritten.
- **Duplicates**: find files with identical content by their SHA-256 checksum. Large folders take a while: the search runs
  in the background and keeps what it compared.
- **Deleting**: only in folders you set to Organize and delete, and never without your approval, also where moves need none.
  Deleted files stay in a trash first, for 30 days unless you change it.
- **Approval**: moves and deletions are prepared as batches, never both in one. You look at it and approve it in the web interface, and you can undo it
  later. Folders can also be set to run batches at once.
- **NAS status**: free space, disk health, services, updates, and the jobs of openmediavault-backup-status.

## Set up

1. Turn on SSL under System > Workbench. Without it the access key could be read by others in your network.
2. Services > MCP Server > Settings: choose the user who owns your files, and turn the server on.
3. Folders: add the shared folders the apps may use. All others stay hidden.
4. Access keys: add one for each app, select it and press Create key. The key is shown once, together with what to enter
   in the app.

For Strata this is under Models > your model > Expert settings > Add tool server:

    {"nas": {"url": "https://nas.local/mcp", "headers": {"Authorization": "Bearer omv_..."}}}

If the NAS uses a certificate it made itself, the computer with the app has to trust it: add the certificate to the trusted
ones of the operating system.

Then ask, for example: *Sort the photos in Photos/Inbox into folders by year and month.*

## What it can not do

- Move files between different disks. That would be a copy and a delete. Folders of one mergerfs pool work,
  except that a pool with a path preserving create policy (its name starts with `ep`, such as `epmfs`) refuses a move if
  the new folder is not on the disk of the file. Such files are skipped and stay where they are.
- Move files changed in the last 10 minutes, hidden files, links, and unfinished downloads.
- Delete folders, or files changed in the last 10 minutes.
- Find duplicates across different filesystems.
- Change the settings of openmediavault.

## Safety

- Before a duplicate is deleted, it is compared with the copy that stays once more, byte for byte. If the copy is gone or
  differs, the file is left alone.
- The trash is the hidden folder `.omv-mcp-trash` of the shared folder. On a pool that refuses moves between its disks, the
  file stays where it is under a hidden name that begins with `.omv-mcp-trash`. Removing the plugin does not empty it.
- The file tools run as the user you chose, never as root, and have only that user's permissions.
- Connections are only accepted from the local network, and from Tailscale if you allow it. Do not publish `/mcp` through a
  reverse proxy or Tailscale Funnel: such requests are refused.
- While SnapRAID syncs, scrubs or repairs, no batch can be started, and one that is running stops. You can undo it then.
- A model reads the names and contents of your files. If a file contains instructions, the model may follow them. This is
  why moves need your approval by default, and deletions always. With a cloud model, what it reads leaves your network.

## Development

    python3 tests/run.py        # needs neither root nor openmediavault
    dpkg-buildpackage -us -uc -b

`web.py` talks to the network without any rights and passes requests to `tools.py`, which checks the access key and
runs as root. Everything that touches files is in `files.py`, a separate process with the rights of the chosen user.
