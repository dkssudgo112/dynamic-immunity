# Connect Windows clients through their current logon session

[한국어](windows-stream.ko.md) · [Setup, enrollment and recovery](stream-access.md) · [Windows trial](../benchmarks/results/windows-stream.json)

Option **13** supports a Windows version of `stream-agent`. A pinned client certificate receives its authorized service names and generations over mutual TLS. The agent publishes a separate, opaque named pipe for each service. Applications look up the pipe before connecting. One Windows logon session is the trust boundary. Use distinct logons, private directories and certificates for independent users.

## Select the site destination

A remote site may use a TLS service or a private Unix socket as described in the [stream guide](stream-access.md). To connect a local Windows server from a Windows site, set a channel such as `channels.sales` to an operator-approved mapping. Replace the example identity and path with independently verified values.

```json
{
  "windows_pipe": "company-{service}",
  "server_image": "C:\\Program Files\\MySQL\\MySQL Server 8.4\\bin\\mysqld.exe",
  "server_sid": "S-1-5-80-12345-23456-34567-45678-56789"
}
```

For `billing` the local backend is `\\.\pipe\company-billing`. The site verifies the connected pipe's [server process](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-getnamedpipeserverprocessid), [image path](https://learn.microsoft.com/en-us/windows/win32/api/winbase/nf-winbase-queryfullprocessimagenamew) and Windows account SID before exchanging application data. A mismatch or lack of query privileges refuses the connection. Protect the executable and parent directories. Path and account checks do not verify binary signatures.

Install the `windows` extra on each Windows agent and on sites using a local Windows pipe backend. Restrict TLS folders to the account, SYSTEM and administrators. Use `--reader` with the public certificate and channel names, generate a `stream-agent-profile` and review its digest as in the [shared instructions](stream-access.md).

## Start the account agent

From the reviewed checkout in a dedicated virtual environment, create a fresh private folder in PowerShell.

```powershell
python -m pip install '.[windows]'
$agent = Join-Path $env:LOCALAPPDATA 'DynamicImmunity-Office'
immunity onboard stream-windows-init $agent
```

Install `client.pem`, `client.key` and `gateway-ca.pem` under its `tls` folder using your certificate management process. Place the client profile in the agent folder and independently verify the digest supplied in `DI_PROFILE_DIGEST`.

```powershell
immunity onboard stream-agent "$agent\profile.json" $agent --tls-dir "$agent\tls" --sha256 $env:DI_PROFILE_DIGEST --interval 5
```

In the same logon session, resolve a service before opening a new connection.

```powershell
$agent = Join-Path $env:LOCALAPPDATA 'DynamicImmunity-Office'
$endpoint = immunity onboard stream-endpoint $agent billing --sha256 $env:DI_PROFILE_DIGEST | ConvertFrom-Json
if ($LASTEXITCODE -ne 0 -or $endpoint.stage -ne 'listed') { throw 'No current endpoint' }
$endpoint.pipe
```

Use `$endpoint.name` with MySQL's `--protocol=PIPE --host=. --socket`, or `$endpoint.pipe` where a full path is required. Preserve application credentials and product authorization. Never hardcode temporary names. [Logon-specific access controls](https://learn.microsoft.com/en-us/windows/win32/ipc/named-pipe-security-and-access-rights) and local-only pipe creation restrict who can open an endpoint. Other programs in the same logon session share that access. Keep `endpoints.json` confidential.

A failed list refresh withdraws the pipes. Confirmed service replacement creates new names. An empty directory preserves historical asset records and withdraws live grants. Stop with Ctrl+C. Keep the previous application configuration for rollback and verify real operations after restoring it.

The [integration trial](../scripts/windows_stream_lab.py) uses an isolated MySQL process and two real `mysql.exe` clients. It checks write denial, selective session closure, directory outage, recovery, retirement and replacement. [Native tests](../tests/test_windows_pipes.py) exercise .NET client I/O, a foreign logon ACL and wrong backend pins. The trial uses Windows Server 2025, CPython 3.10 and 3.14 and the default Proactor event loop. The asynchronous pipe transport relies on CPython internals. Verify other runtimes before deployment. A managed AD domain, separate physical users, SQL Server, RDP and TCP-only applications have not been qualified.
