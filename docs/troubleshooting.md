# Troubleshooting

Meridian runs an agent on your own machine and can be used from a terminal or an editor through MCP. Use these checks when installation, startup, or a model connection does not work as expected.

## Installation fails

- Confirm that Python 3.11 or newer is available with `python --version` or `python3 --version`.
- On Windows, reopen the terminal after installing Python so the updated path is used.
- If the installer cannot download packages, check your network connection and any proxy settings, then run it again.
- Note the exact error message and the step where installation stopped.

## Meridian does not start

- Run `meridian --help` to confirm that the command is on your path.
- If the command is not found, reinstall Meridian or add its installation directory to your path.
- Check whether another process is already using the port Meridian needs.
- Start Meridian in a terminal so startup errors stay visible instead of closing with a window.

## A model or provider connection fails

- Confirm that the provider account is active and that the selected model is available to that account.
- Recheck the provider settings for typing errors. Do not share API keys or tokens in an issue.
- Try a short prompt with a second provider, if one is configured, to see whether the fault is provider specific.
- Record the provider, model name, and error text with secrets removed.

## MCP or editor integration does not connect

- Restart the editor after changing MCP configuration.
- Confirm that the configured command points to the installed Meridian executable.
- Remove duplicate Meridian entries from the editor configuration, then add one entry again.
- Check the editor output or MCP log for the first error, not only the final connection message.

## Reporting a problem

Open an issue with your Meridian version, operating system, Python version, provider and model if relevant, steps to reproduce the problem, expected behaviour, actual behaviour, and redacted logs or error text.
