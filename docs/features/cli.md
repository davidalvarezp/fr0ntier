# Web terminal & CLI

The **CLI Console** page opens a terminal in the browser (WebSocket). The same CLI is
available on the console or over SSH with `vixia cli`.

![CLI](../assets/screenshots/cli-dark.png)

## Editing

The line editor supports history (↑/↓), `TAB` completion, `?` contextual help,
`Ctrl-A/E/U/K/W`, `Ctrl-L` and `Ctrl-C` (also interrupts running commands such as a
packet capture).

## Configuration mode

```text
vixia # config firewall policy
vixia (firewall policy) # edit 0                 ← 0 = new entry with the next ID
new entry '4' added
vixia (4) # set name Guests-to-Internet
vixia (4) # set src_intf GUEST
vixia (4) # set dst_intf WAN
vixia (4) # set service WEB DNS
vixia (4) # set nat enable
vixia (4) # next
vixia (firewall policy) # move 4 before 1
vixia (firewall policy) # end
candidate updated - run 'execute commit' to apply
vixia # execute commit confirm 5 guests policy
```

- `set` / `unset` / `append` / `unselect` on fields; nested fields use dots
  (`set wifi.ssid Office`), tables inside an entry use `config` (`config peers`).
- `show` prints non-default values, `get` prints all fields.
- `end` validates the whole configuration and writes the candidate; `abort` discards.

The configuration sections are listed in the [CLI reference](../reference/cli.md).

## System shell

Super admins can run `execute shell` (or the *System shell* button) to get a real bash
on a pseudo-terminal inside the same window — full-screen tools such as `top`, `less`
and `nano` work. Shell sessions are recorded in the audit log.
