using System.Net;
using System.Text.Json.Nodes;
using Wavvon.Sdk.Generated.Me.App.Profile;
using Wavvon.Sdk.Generated.Models;
using Xunit;

namespace Wavvon.Sdk.Tests;

public sealed class ClientTests
{
    /// <summary>A hub with a token that can be revoked mid-run and a flaky <c>/channels</c>.</summary>
    private sealed class TokenHub(params string[] capabilities)
    {
        private int _tokens;
        private string _valid = "";
        public int Flaky { get; set; }
        public List<string> Log { get; } = [];
        public string? Profile { get; private set; }
        public void Revoke() => _valid = "revoked";

        public FakeHandler Handler => new((request, body) =>
        {
            var path = request.RequestUri!.AbsolutePath;
            lock (Log)
            {
                Log.Add($"{request.Method} {path}");
            }
            switch (path)
            {
                case "/info":
                    return Http.Json(new { public_key = "aa", capabilities });
                case "/auth/challenge":
                    return Http.Json(new { challenge = new string('0', 64), scheme = "tagged-v2" });
                case "/auth/verify":
                    _valid = $"t{++_tokens}";
                    return Http.Json(new { token = _valid, scope = "member", canonical_pubkey = "me" });
            }
            if (request.Headers.Authorization?.ToString() != $"Bearer {_valid}")
            {
                return Http.Text(HttpStatusCode.Unauthorized, "expired");
            }
            if (path == "/channels" && Flaky-- > 0)
            {
                return Http.Text(HttpStatusCode.TooManyRequests);
            }
            if (path == "/missing")
            {
                return Http.Text(HttpStatusCode.NotFound, "no such thing");
            }
            if (path == "/me/app/commands")
            {
                return Http.Text(HttpStatusCode.OK);
            }
            if (path == "/me/app/profile")
            {
                Profile = body;
                return Http.Text(HttpStatusCode.OK);
            }
            if (path == "/me/app")
            {
                return Profile is null
                    ? Http.Text(HttpStatusCode.NotFound, "no app")
                    : Http.Json(new { pubkey = "me", name = "Echo", commands = Array.Empty<object>(), needs = new[] { new { permission = "messages.send", held = false } } });
            }
            if (path == "/me/events")
            {
                var query = request.RequestUri.Query;
                lock (Log)
                {
                    Log.Add(query);
                }
                return query == "?cursor=1"
                    ? Http.Json(new { type = "replay_unavailable", earliest_seq = 40, earliest_at = 9 }, HttpStatusCode.Gone)
                    : Http.Json(new[] { new { type = "hub_event", seq = 42, @event = "member.joined", hub_url = "h", at = 1, payload = new { a = 1 }, replayed = true } });
            }
            return Http.Json(new[] { new { id = "c1", name = "general" } });
        });

        public WavvonClient Client(RetryOptions? retry = null) => new(new WavvonClientOptions
        {
            HubUrl = new Uri("http://hub"),
            Identity = Identity.FromSeed(new byte[32]),
            Retry = retry ?? Fast.Retry,
            Handler = Handler,
        });
    }

    [Fact]
    public async Task AddsTheBearerReauthenticatesOnceOn401AndRetriesTheCall()
    {
        var ct = TestContext.Current.CancellationToken;
        var hub = new TokenHub();
        using var client = hub.Client();
        var states = new List<SessionState>();
        client.StateChanged += (_, s) => states.Add(s);

        Assert.Single((await client.Rest.Channels.GetAsync(cancellationToken: ct))!);
        hub.Revoke();
        Assert.Equal("general", (await client.Rest.Channels.GetAsync(cancellationToken: ct))![0].Name);

        Assert.Equal(2, hub.Log.Count(l => l == "POST /auth/verify"));
        Assert.Equal([SessionState.Authenticating, SessionState.Ready, SessionState.Authenticating, SessionState.Ready], states);
        Assert.Equal("me", client.CanonicalPubkey);
    }

    [Fact]
    public async Task ConcurrentCallsShareOneLogin()
    {
        var ct = TestContext.Current.CancellationToken;
        var hub = new TokenHub();
        using var client = hub.Client();
        await Task.WhenAll(Enumerable.Range(0, 8).Select(_ => client.Rest.Channels.GetAsync(cancellationToken: ct)));
        Assert.Equal(1, hub.Log.Count(l => l == "POST /auth/verify"));
    }

    [Fact]
    public async Task Retries429AndFailsLoudlyOnceTheBudgetIsSpent()
    {
        var ct = TestContext.Current.CancellationToken;
        var hub = new TokenHub();
        using var client = hub.Client(Fast.Retry with { MaxAttempts = 3 });
        hub.Flaky = 2;
        Assert.NotNull(await client.Rest.Channels.GetAsync(cancellationToken: ct));
        hub.Flaky = 10;
        var e = await Assert.ThrowsAsync<HubUnavailableException>(() => client.Rest.Channels.GetAsync(cancellationToken: ct));
        Assert.Equal(HttpStatusCode.TooManyRequests, e.LastStatus);
    }

    [Fact]
    public async Task ADefinitiveRefusalThrowsHubExceptionWithTheHubsWords()
    {
        var hub = new TokenHub();
        using var client = hub.Client();
        using var request = new HttpRequestMessage(HttpMethod.Get, "missing");
        var e = await Assert.ThrowsAsync<HubException>(() => client.SendAsync(request, TestContext.Current.CancellationToken));
        Assert.Equal(HttpStatusCode.NotFound, e.Status);
        Assert.Equal("no such thing", e.Body);
    }

    [Fact]
    public async Task GatesAppRegistrationOnTheAppsRegisterCapability()
    {
        var ct = TestContext.Current.CancellationToken;
        using var without = new TokenHub().Client();
        var e = await Assert.ThrowsAsync<UnsupportedByHubException>(() => without.SetAppCommandsAsync([], ct));
        Assert.Equal("apps.register", e.Capability);

        var hub = new TokenHub("apps.register");
        using var with = hub.Client();
        await with.SetAppCommandsAsync([new AppCommandDef { Name = "echo", Description = "Echo" }], ct);
        Assert.Contains("PUT /me/app/commands", hub.Log);
    }

    [Fact]
    public async Task DeclaresNeedsOnlyToAHubThatAdvertisesAppsNeeds()
    {
        var ct = TestContext.Current.CancellationToken;
        ProfilePutRequestBody Profile() => new()
        {
            Name = "Echo",
            Needs = [new AppNeed { Permission = "messages.send" }, new AppNeed { Permission = "messages.manage", ChannelId = "c1" }],
        };

        var hub = new TokenHub("apps.register", "apps.needs");
        using var client = hub.Client();
        Assert.Null(await client.GetAppRegistrationAsync(ct));
        await client.SetAppProfileAsync(Profile(), ct);
        Assert.Equal(
            """{"name":"Echo","needs":[{"permission":"messages.send"},{"channel_id":"c1","permission":"messages.manage"}]}""",
            Canonical(hub.Profile!));
        var registration = await client.GetAppRegistrationAsync(ct);
        var need = Assert.Single(registration!.Needs!);
        Assert.Equal("messages.send", need.Permission);
        Assert.False(need.Held);

        var old = new TokenHub("apps.register");
        using var oldClient = old.Client();
        var profile = Profile();
        await oldClient.SetAppProfileAsync(profile, ct);
        Assert.Equal("""{"name":"Echo"}""", Canonical(old.Profile!));
        Assert.Equal(2, profile.Needs!.Count);

        var cleared = new TokenHub("apps.register", "apps.needs");
        using var clearClient = cleared.Client();
        await clearClient.SetAppProfileAsync(new ProfilePutRequestBody { Name = "Echo", Needs = [] }, ct);
        Assert.Equal("""{"name":"Echo","needs":[]}""", Canonical(cleared.Profile!));
    }

    /// <summary>The JSON with object keys sorted, so a comparison does not depend on field order.</summary>
    private static string Canonical(string json)
    {
        static JsonNode? Sort(JsonNode? node) => node switch
        {
            JsonObject o => new JsonObject(
                o.OrderBy(p => p.Key, StringComparer.Ordinal).Select(p => KeyValuePair.Create(p.Key, Sort(p.Value?.DeepClone())))),
            JsonArray a => new JsonArray([.. a.Select(e => Sort(e?.DeepClone()))]),
            _ => node?.DeepClone(),
        };
        return Sort(JsonNode.Parse(json))!.ToJsonString();
    }

    [Fact]
    public async Task PollsHubEventsAfterACursorAndReportsACursorOutsideTheWindow()
    {
        var hub = new TokenHub();
        using var client = hub.Client();
        var events = await client.PollEventsAsync(cursor: 41, cancellationToken: TestContext.Current.CancellationToken);
        Assert.Equal(42, Assert.Single(events).Seq);
        Assert.Equal("member.joined", events[0].Event);
        Assert.Contains("?cursor=41", hub.Log);
        var gone = await Assert.ThrowsAsync<ReplayUnavailableException>(() => client.PollEventsAsync(cursor: 1, cancellationToken: TestContext.Current.CancellationToken));
        Assert.Equal(40, gone.EarliestSeq);
    }
}
