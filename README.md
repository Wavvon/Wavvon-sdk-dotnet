# Wavvon.Sdk

[![NuGet](https://img.shields.io/nuget/v/Wavvon.Sdk)](https://www.nuget.org/packages/Wavvon.Sdk)
[![CI](https://github.com/Wavvon/Wavvon-sdk-dotnet/actions/workflows/ci.yml/badge.svg)](https://github.com/Wavvon/Wavvon-sdk-dotnet/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue)](LICENSE)
[![.NET](https://img.shields.io/badge/.NET-8%20%7C%2010-512BD4?logo=dotnet)](src/Wavvon.Sdk/Wavvon.Sdk.csproj)

Write programs that talk to a [Wavvon](https://github.com/Wavvon) hub in C#:
bots, apps with slash commands and buttons, event consumers, mini-app hosts,
and receivers for outgoing webhooks.

A program on Wavvon is a client like any other: an Ed25519 keypair, the same
challenge-response login, the same permissions. There is no bot account. What
makes a program an *app* is a role carrying `apps.register`. The design this
package implements is
[sdk.md](https://github.com/Wavvon/Wavvon-docs/blob/main/docs/sdk.md) (tier 1).

- .NET 8 and .NET 10. Nullable-annotated, async with `CancellationToken`
  throughout, `IAsyncEnumerable` for event streams and paging.
- Depends on `Microsoft.Kiota.Bundle` (the generated REST client) and
  `NSec.Cryptography` (Ed25519; the BCL has none). HKDF, HMAC-SHA256 and
  WebSockets come from the BCL.
- `Wavvon.Sdk.AspNetCore` adds one minimal-API extension for the webhook.
- Apache-2.0, so a closed-source program can use it.

## Install

```sh
dotnet add package Wavvon.Sdk
dotnet add package Wavvon.Sdk.AspNetCore   # only for MapWavvonDispatch
```

## Quick start

```csharp
using Wavvon.Sdk;
using Wavvon.Sdk.AspNetCore;
using Wavvon.Sdk.Generated.Models;
using Wavvon.Sdk.Generated.Me.App.Profile;

// A 32-byte Ed25519 seed, hex. It never leaves the process.
using var identity = Identity.FromSeed(Environment.GetEnvironmentVariable("WAVVON_SEED")!);
using var client = new WavvonClient(new WavvonClientOptions
{
    HubUrl = new Uri("https://hub.example"),
    Identity = identity,
    InviteCode = Environment.GetEnvironmentVariable("WAVVON_INVITE"), // first run, invite-only hub
});
var hub = await client.InfoAsync();

var app = WebApplication.CreateSlimBuilder(args).Build();
app.MapWavvonDispatch("/hook", new DispatchHandlerOptions
{
    HubPublicKey = hub.PublicKey!,
    OnSlashCommand = (inv, ct) => Task.FromResult(new AppResponse { Reply = new AppReply($"you said: {inv.ArgsRaw}") }),
});
await app.StartAsync();

await client.SetAppProfileAsync(new ProfilePutRequestBody
{
    Name = "Echo",
    WebhookUrl = "https://bot.example/hook",
    // What the program needs to run, so an admin sees what is missing. Grants nothing.
    Needs = [new AppNeed { Permission = "messages.send" }],
});
await client.SetAppCommandsAsync([new AppCommandDef { Name = "echo", Description = "Repeat after me" }]);

await using var events = client.Connect();
await foreach (var e in events.ReadAllAsync())
{
    switch (e)
    {
        case MessageEvent m: Console.WriteLine($"{m.Message.Sender}: {m.Message.Content}"); break;
        case UnknownEvent u: Console.WriteLine($"new frame type: {u.RawType}"); break;
    }
}
```

A fuller one is [samples/EchoBot](samples/EchoBot/Program.cs).

## What is in it

| Piece | Entry point |
|---|---|
| Login (challenge, sign, verify) that renews itself | `WavvonClient`, `WavvonAuth.AuthenticateAsync`, `Identity` |
| Every REST route, generated from `openapi.yaml` by Kiota | `client.Rest` (for example `client.Rest.Channels[id].Messages.PostAsync(...)`) |
| Any request through the session | `client.SendAsync(HttpRequestMessage)` |
| Retry with backoff on 429, 5xx, timeouts | built into both of the above; `RetryPolicy` |
| Capability checks | `HasCapabilityAsync`, `RequireCapabilityAsync` |
| Keyset paging to the end of a list | `Pager.PaginateAsync` |
| WebSocket events with resume after reconnect | `client.Connect()` -> `EventConnection.ReadAllAsync` |
| HTTP polling instead of a socket | `PollEventsAsync(cursor)` |
| App registration | `SetAppProfileAsync`, `SetAppCommandsAsync`, `SetAppSubscriptionsAsync`, `GetAppRegistrationAsync` |
| Declared permission needs, read back with `Held` per entry | `SetAppProfileAsync` with `Needs`, `GetAppRegistrationAsync` |
| Slash command and button webhooks | `DispatchHandler`, `WebhookVerifier.VerifyDispatch`, `MapWavvonDispatch` |
| Outgoing webhook receiver | `WebhookVerifier.VerifyOutgoingWebhook` |
| Mini-app host | `EventConnection.AnnounceAppAsync`, `DismissAppAsync`, `SendMiniAppMessageAsync` |
| Voice: join a room, send and receive end-to-end encrypted Opus, proximity zones | `client.JoinVoiceAsync(channelId)` -> `Voice.SendOpusAsync`, `ReadAllAsync`, `SetPosition` |
| Program identity: a control chain with this program as its only device, saved as a `wavvon.identity-keys` file | `ProgramIdentity.Create`, `Load`, `KeyFileJson` |
| Home hubs and the device key, published only when you call (voice needs neither: its record travels in the join) | `client.Devices.PublishHomeHubsAsync`, `PublishDeviceKeyAsync` |
| Peers' chains and device keys checked and pinned (rollback refused, changes announced) | `client.Devices.Changed`, `AcceptIdentityHeadAsync`, `AcceptDeviceKeyAsync`, `IStateStore` |

Request and response bodies of `client.Rest` are Kiota's generated classes,
named after the spec (`ProfilePutRequestBody`, `AppCommandDef`).
App registration takes them directly, so a field the spec adds is usable the
day it is regenerated.

The verifiers take headers as a `Func<string, string?>` and the body as raw
bytes, so they work with any web framework: in ASP.NET Core,
`name => request.Headers[name]`.

## Voice needs a program identity

A bare key (`Identity.FromSeed`) signs in for REST, webhooks and the socket.
Voice needs more: the hub wraps voice keys to a device key certified by the
identity's control chain, so `JoinVoiceAsync` throws
`NoIdentityControlException` for a bare key.

```csharp
// First run: create the identity and keep the file. It holds private keys.
using var identity = ProgramIdentity.Create("my bot");
File.WriteAllText("bot.keys.json", identity.KeyFileJson());
// Later runs: ProgramIdentity.Load(File.ReadAllText("bot.keys.json"))

using var client = new WavvonClient(new WavvonClientOptions { HubUrl = hubUrl, Identity = identity });
await client.Devices.PublishHomeHubsAsync([hubUrl.AbsoluteUri]); // once, before voice
await using var voice = await client.JoinVoiceAsync(channelId);
```

The identity a hub sees is `identity.IdentityId`; `identity.PublicKey` is
this device's subkey. The program is the only device and holds its own
controller key, with no recovery set up. Pins (peers' chains and device keys)
and this device's DH secret live in an `IStateStore` (`StateStore` option;
in memory by default, so give it a persistent one to keep the device key and
the pins across restarts).

## Capabilities each feature needs

Hubs say what they support in `GET /info` `capabilities`. The SDK checks those
strings and never compares version numbers. A feature the hub does not
advertise throws `UnsupportedByHubException`.

| Feature | Capability |
|---|---|
| `SetAppProfileAsync`, `SetAppCommandsAsync`, `SetAppSubscriptionsAsync`, `GetAppRegistrationAsync`, embeds, game cards | `apps.register` |
| `Needs` in `SetAppProfileAsync` (left out, not refused, on a hub without it) | `apps.needs` |
| `VerifyDispatch` / `VerifyOutgoingWebhook` (they require `X-Wavvon-Signature-V1`) | `webhooks.signedtimestamp` |
| Paging `GET /users`, `/conversations/{id}/messages`, `/admin/reports` | `list.cursor` |
| Paging bans, mutes, invites, pending, conversations, pins, polls | `list.cursor.lists` |
| `PingMessage` / `PongEvent` over the socket | `ws.ping` |
| `JoinVoiceAsync` | `channels.voice`, `voice.webrtc` and `voice.devicekeys` |
| `PublishDeviceKeyAsync` (and so the first `JoinVoiceAsync`) | `identity.control` and `dms.devices` |

Login, REST, the socket and polling need no capability.

## Behaviour you can rely on

- **A transient failure is never an answer.** 429, 5xx, timeouts and network
  errors are retried with capped exponential backoff and full jitter. If the
  budget runs out you get `HubUnavailableException`, not an empty list or a
  404. A definitive refusal is `HubException` with the hub's own words. Set
  `RetryOptions.MaxAttempts = int.MaxValue` to wait forever.
- **Sessions renew themselves.** A 401 triggers one fresh login (shared by
  concurrent callers) and a retry. `client.StateChanged` and
  `events.StateChanged` show when it is happening.
- **Unknown is delivered.** A socket frame or dispatch type this version does
  not model reaches you as `UnknownEvent` / `UnknownDispatch` with the raw
  payload.
- **Missed events are replayed.** The event connection remembers the last
  `hub_event` seq (`LastSeq`) and asks the hub to resume from it after every
  reconnect, dropping anything the replay repeats. If the gap is older than
  the hub keeps (72 hours) you get `ReplayUnavailableEvent`. Register the app
  profile before `Connect()`: the hub only pushes and replays events on a
  socket opened by a registered app.
- **The seed stays with you.** No call sends a seed or private key anywhere.
- **Nothing about your identity is published behind your back.** Home hubs and
  the device key are written only by `PublishHomeHubsAsync` and
  `PublishDeviceKeyAsync` (or the first `JoinVoiceAsync` after you named home
  hubs).

## Conformance

Every signed byte sequence is checked against the shared wire vectors in
Wavvon-server (`crates/identity/wire-vectors.json`, format 1): the auth
challenge, the Ed25519 dispatch signature, the outgoing-webhook HKDF +
HMAC, the control chain (genesis, transfer, recovery with its evidence), the
subkey cert, the home hub list, the device DH key record, and the voice key
wrap (v2, device to device) and packet seal. CI reads them from Wavvon-server
at commit `e079a4bcd31cb0a13e2631899c6a719dcb27c126`.

The REST client was generated from Wavvon-docs at the commit in
[src/Wavvon.Sdk/Generated/SPEC_COMMIT](src/Wavvon.Sdk/Generated/SPEC_COMMIT).

## Licence

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
