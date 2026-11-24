# Troubleshooting & recovery

## I committed something and lost access

If commit-confirmed was on, **wait**: the previous version is restored automatically
when the timer expires (default 5 minutes), even across a reboot.

## Locked out without commit-confirmed

From the console (HDMI/serial) or SSH:

```bash
sudo vixia console          # rescue menu
```

The menu shows the status and offers: interfaces, CLI, **reset an administrator
password**, **confirm a pending commit**, **roll back to a previous version**, **factory
configuration**, restart services, reboot and shell. Equivalent commands:

```bash
sudo vixia passwd admin
sudo vixia cli execute revision list
sudo vixia cli execute rollback-now 7
```

## The web UI does not answer

```bash
systemctl status vixia
journalctl -u vixia -n 100
ss -tlnp | grep 8443
sudo vixia cli get system interface
```

Check that `https` is in the administrative access of the interface you connect to and
that your address is inside *trusted hosts*.
