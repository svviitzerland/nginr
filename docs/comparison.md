# Comparison

What is part of each server, without extra modules.

## Side by side

| Feature | nginx | Caddy | Pingora | **nginr** |
|---|:---:|:---:|:---:|:---:|
| **Setup** | | | | |
| Automatic HTTPS | module | ✅ | | ✅ |
| Simple config file | | ✅ | | ✅ |
| Converts your nginx.conf | | | | ✅ |
| **Speed** | | | | |
| One worker per core, shared nothing | ✅ | | | ✅ |
| No garbage collector pauses | ✅ | | ✅ | ✅ |
| Response cache | ✅ | plugin | ✅ | ✅ |
| **Safety** | | | | |
| Memory safe | | ✅ | ✅ | ✅ |
| Rate limiting | ✅ | plugin | ✅ | ✅ |
| Web application firewall | module | plugin | | ✅ |
| Bans for repeat offenders | | | | ✅ |
| **Operation** | | | | |
| Active health checks | paid | ✅ | ✅ | ✅ |
| TCP proxy | ✅ | plugin | ✅ | ✅ |
| Mail proxy | ✅ | | | ✅ |
| Zero downtime binary upgrade | ✅ | | ✅ | ✅ |
| Reload without restarting workers | | ✅ | | ✅ |

Pingora is a library to build a proxy with, the others are servers that are ready to run. Speed is compared in the [benchmarks](benchmarks.md).

## When something else fits better

- **You need `.htaccess`.** nginr does not read these files, so Apache is the better choice for shared hosting
- **You rely on Lua, njs or nginx modules.** nginr has none of them. Many of their common uses are built in, others are [plugins](plugins.md)
- **You need decades of experience behind it.** nginx has been in use for more than twenty years, and nginr is young

Each [migration guide](migrate/README.md) ends with a list of what nginr can not do (yet).

[← All guides](README.md)
