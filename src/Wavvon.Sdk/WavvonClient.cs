using System.Net;
using System.Net.Http.Headers;
using System.Net.WebSockets;
using System.Text.Json;
using Microsoft.Kiota.Abstractions.Authentication;
using Microsoft.Kiota.Http.HttpClientLibrary;
using Microsoft.Kiota.Serialization.Json;
using Wavvon.Sdk.Generated;
using Wavvon.Sdk.Generated.Me.App.Commands;
using Wavvon.Sdk.Generated.Me.App.Profile;
using Wavvon.Sdk.Generated.Me.App.Subscriptions;
using Wavvon.Sdk.Generated.Me.Events;
using Wavvon.Sdk.Generated.Models;

namespace Wavvon.Sdk;

/// <summary>Where the client's session stands.</summary>
public enum SessionState
{
    /// <summary>No session (before the first call, or after a login failed).</summary>
    SignedOut,

    /// <summary>Logging in. After a session died, this is the reconnecting state of REST.</summary>
    Authenticating,

    /// <summary>A session is held.</summary>
    Ready,
}

/// <summary>Options for <see cref="WavvonClient"/>.</summary>
public sealed record WavvonClientOptions
{
    /// <summary>The hub's base URL, for example <c>https://hub.example</c>.</summary>
    public required Uri HubUrl { get; init; }

    /// <summary>
    /// What the program signs in with: a <see cref="ProgramIdentity"/> (signs in as its identity id;
    /// needed for voice) or a bare key from <see cref="Identity.FromSeed(string)"/> (REST, webhooks and
    /// the socket only). The client signs with it and never disposes it.
    /// </summary>
    public required Identity Identity { get; init; }

    /// <summary>Admits the program on an <c>invite_only</c> hub. Only needed the first time.</summary>
    public string? InviteCode { get; init; }

    /// <summary>Certificates presented at every login; see <see cref="WavvonAuth.AuthenticateAsync"/>.</summary>
    public IReadOnlyList<System.Text.Json.JsonElement>? Certifications { get; init; }

    /// <summary>The retry budget for every request and for reconnects.</summary>
    public RetryOptions Retry { get; init; } = RetryOptions.Default;

    /// <summary>
    /// The HTTP transport, for proxies, custom TLS or tests. The client does not dispose a handler
    /// passed here. When <see langword="null"/>, the client owns a <see cref="SocketsHttpHandler"/>.
    /// </summary>
    public HttpMessageHandler? Handler { get; init; }

    /// <summary>
    /// Where <see cref="WavvonClient.Devices"/> keeps this install's device key and the chains and device
    /// keys pinned for peers. <see langword="null"/>: in memory, for the life of the client (a new device
    /// key at every start).
    /// </summary>
    public IStateStore? StateStore { get; init; }

    /// <summary>The name of this install's device record; empty: the program identity's device label.</summary>
    public string DeviceLabel { get; init; } = "";
}

/// <summary>
/// A program's connection to one hub: a session that renews itself, the generated REST client
/// (<see cref="Rest"/>), capability checks, app registration and the event connection.
/// </summary>
/// <remarks>
/// Every REST call through <see cref="Rest"/> or <see cref="SendAsync"/> carries the bearer,
/// retries 429, 5xx, timeouts and network errors, and logs in again once on a 401. A failure that
/// survives that throws <see cref="HubUnavailableException"/> (transient) or
/// <see cref="HubException"/> (a definitive answer); a transient failure never reads as an answer.
/// </remarks>
public sealed class WavvonClient : IDisposable
{
    private readonly WavvonClientOptions _options;
    private readonly Uri _hubUrl;
    private readonly HttpMessageInvoker _transport;
    private readonly HttpClient _http;
    private readonly object _gate = new();
    private volatile Session? _session;
    private Task<Session>? _loggingIn;
    private SessionState _state = SessionState.SignedOut;
    private HubInfo? _info;

    /// <summary>Creates a client. Nothing is sent until the first call.</summary>
    public WavvonClient(WavvonClientOptions options)
    {
        ArgumentNullException.ThrowIfNull(options);
        _options = options;
        var url = options.HubUrl.AbsoluteUri;
        _hubUrl = new Uri(url.EndsWith('/') ? url : url + "/");
        _transport = options.Handler is null
            ? new HttpMessageInvoker(new SocketsHttpHandler { PooledConnectionLifetime = TimeSpan.FromMinutes(5) }, disposeHandler: true)
            : new HttpMessageInvoker(options.Handler, disposeHandler: false);
        // Per-attempt timeouts live in the retry policy; an overall one would cut a patient retry short.
        _http = new HttpClient(new SessionHandler(this)) { BaseAddress = _hubUrl, Timeout = Timeout.InfiniteTimeSpan };
        var adapter = new HttpClientRequestAdapter(new AnonymousAuthenticationProvider(), httpClient: _http)
        {
            BaseUrl = _hubUrl.AbsoluteUri.TrimEnd('/'),
        };
        Rest = new WavvonRestClient(adapter);
        Devices = new Devices(this, options.StateStore ?? new MemoryStateStore(), options.DeviceLabel ?? "");
    }

    /// <summary>The hub's base URL, ending in a slash.</summary>
    public Uri HubUrl => _hubUrl;

    /// <summary>This install's device layer: home hubs, the device key, the peers' chains and device pins.</summary>
    public Devices Devices { get; }

    /// <summary>Every REST route, generated from <c>openapi.yaml</c> by Kiota. Bearer, retry and re-auth are built in.</summary>
    public WavvonRestClient Rest { get; }

    /// <summary>The program's identity.</summary>
    public Identity Identity => _options.Identity;

    /// <summary>The identity the hub attributes this program's actions to, once logged in.</summary>
    public string? CanonicalPubkey => _session?.CanonicalPubkey;

    /// <summary>Raised on every session state change.</summary>
    public event EventHandler<SessionState>? StateChanged;

    /// <summary>The current session state.</summary>
    public SessionState State
    {
        get
        {
            lock (_gate)
            {
                return _state;
            }
        }
    }

    /// <summary>The current session, logging in if there is none.</summary>
    public Task<Session> LoginAsync(CancellationToken cancellationToken = default) =>
        _session is { } session ? Task.FromResult(session) : ReloginAsync(null, cancellationToken);

    /// <summary>
    /// Sends any request through the session: an escape hatch for a route the generated client
    /// models awkwardly. A relative URI is resolved against the hub URL. Non-success throws.
    /// </summary>
    public Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken = default) =>
        _http.SendAsync(request, cancellationToken);

    /// <summary><c>GET /info</c>, cached after the first call; <paramref name="refresh"/> reads it again. Needs no session.</summary>
    public async Task<HubInfo> InfoAsync(bool refresh = false, CancellationToken cancellationToken = default)
    {
        if (_info is { } cached && !refresh)
        {
            return cached;
        }
        using var response = await RetryPolicy.SendAsync(
            ct => _transport.SendAsync(new HttpRequestMessage(HttpMethod.Get, new Uri(_hubUrl, "info")), ct),
            _options.Retry,
            cancellationToken).ConfigureAwait(false);
        var body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HubException(response.StatusCode, body);
        }
        using var doc = JsonDocument.Parse(body);
        var info = new JsonParseNode(doc.RootElement).GetObjectValue(HubInfo.CreateFromDiscriminatorValue)
            ?? throw new HubException(response.StatusCode, "GET /info answered null");
        _info = info;
        return info;
    }

    /// <summary>Whether the hub advertises <paramref name="capability"/>. Capabilities, never versions.</summary>
    public async Task<bool> HasCapabilityAsync(string capability, CancellationToken cancellationToken = default) =>
        (await InfoAsync(cancellationToken: cancellationToken).ConfigureAwait(false)).Capabilities?.Contains(capability) == true;

    /// <summary>Throws <see cref="UnsupportedByHubException"/> unless the hub advertises <paramref name="capability"/>.</summary>
    public async Task RequireCapabilityAsync(string capability, CancellationToken cancellationToken = default)
    {
        if (!await HasCapabilityAsync(capability, cancellationToken).ConfigureAwait(false))
        {
            throw new UnsupportedByHubException(capability);
        }
    }

    /// <summary>
    /// Registers or replaces this identity's app profile (<c>apps.register</c>). Do it before
    /// <see cref="Connect"/>: the hub only pushes hub events to a socket opened by a registered app.
    /// </summary>
    /// <remarks>
    /// <see cref="ProfilePutRequestBody.Needs"/> declares the permissions the program needs, so an
    /// admin sees what is missing; it grants nothing. <see langword="null"/> keeps the stored list,
    /// an empty list clears it. On a hub without <c>apps.needs</c> the field is left out and the
    /// rest of the profile is still registered.
    /// </remarks>
    public async Task SetAppProfileAsync(ProfilePutRequestBody profile, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(profile);
        await RequireCapabilityAsync("apps.register", cancellationToken).ConfigureAwait(false);
        if (profile.Needs is not null && !await HasCapabilityAsync("apps.needs", cancellationToken).ConfigureAwait(false))
        {
            profile = WithoutNeeds(profile);
        }
        await Rest.Me.App.Profile.PutAsync(profile, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A copy of <paramref name="profile"/> without <c>needs</c>, through the wire form so that no
    /// field (including <see cref="ProfilePutRequestBody.AdditionalData"/>) is lost and the caller's
    /// object is left as it was.
    /// </summary>
    private static ProfilePutRequestBody WithoutNeeds(ProfilePutRequestBody profile)
    {
        using var writer = new JsonSerializationWriter();
        writer.WriteObjectValue(null, profile);
        using var content = writer.GetSerializedContent();
        using var doc = JsonDocument.Parse(content);
        var copy = new JsonParseNode(doc.RootElement).GetObjectValue(ProfilePutRequestBody.CreateFromDiscriminatorValue)!;
        copy.Needs = null;
        return copy;
    }

    /// <summary>
    /// <c>GET /me/app</c> (<c>apps.register</c>): this identity's app profile and commands, or
    /// <see langword="null"/> when none is registered. <see cref="AppRegistration.Needs"/> lists the
    /// declared needs with <see cref="AppNeedStatus.Held"/> per entry; it is <see langword="null"/>
    /// on a hub without <c>apps.needs</c>.
    /// </summary>
    public async Task<AppRegistration?> GetAppRegistrationAsync(CancellationToken cancellationToken = default)
    {
        await RequireCapabilityAsync("apps.register", cancellationToken).ConfigureAwait(false);
        try
        {
            return await Rest.Me.App.GetAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
        }
        catch (HubException e) when (e.Status == HttpStatusCode.NotFound)
        {
            return null;
        }
    }

    /// <summary>Replaces this app's slash commands (<c>apps.register</c>).</summary>
    public async Task SetAppCommandsAsync(IEnumerable<AppCommandDef> commands, CancellationToken cancellationToken = default)
    {
        await RequireCapabilityAsync("apps.register", cancellationToken).ConfigureAwait(false);
        var body = new CommandsPutRequestBody { Commands = [.. commands] };
        var stream = await Rest.Me.App.Commands.PutAsync(body, cancellationToken: cancellationToken).ConfigureAwait(false);
        if (stream is not null)
        {
            await stream.DisposeAsync().ConfigureAwait(false);
        }
    }

    /// <summary>Replaces this app's event subscriptions (<c>apps.register</c>). A <c>message.*</c> subscription must name its channels.</summary>
    public async Task SetAppSubscriptionsAsync(IEnumerable<AppSubscription> subscriptions, CancellationToken cancellationToken = default)
    {
        await RequireCapabilityAsync("apps.register", cancellationToken).ConfigureAwait(false);
        var body = new SubscriptionsPutRequestBody { Subscriptions = [.. subscriptions] };
        await Rest.Me.App.Subscriptions.PutAsync(body, cancellationToken: cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Opens the hub WebSocket. It reconnects, re-authenticates and resumes on its own until disposed.
    /// Register the app profile first.
    /// </summary>
    public EventConnection Connect(EventConnectionOptions? options = null) =>
        new(ConnectSocketAsync, ct => ReloginAsync(_session?.Token, ct), _options.Retry, options);

    /// <summary>
    /// <c>GET /me/events</c>: the polling transport, for a program that holds no socket. Returns the
    /// same <see cref="HubEvent"/> envelopes the socket replays, oldest first. Nothing is acknowledged:
    /// pass the last <see cref="HubEvent.Seq"/> handled as <paramref name="cursor"/>.
    /// </summary>
    /// <param name="cursor">Only events after this seq; <see langword="null"/> starts at the beginning of the hub's 72-hour window.</param>
    /// <param name="limit">Page size; <see langword="null"/> is the hub default.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="ReplayUnavailableException">The cursor is older than the window.</exception>
    public async Task<IReadOnlyList<HubEvent>> PollEventsAsync(long? cursor = null, int? limit = null, CancellationToken cancellationToken = default)
    {
        var query = string.Join("&", new[] { cursor is { } c ? $"cursor={c}" : null, limit is { } l ? $"limit={l}" : null }.OfType<string>());
        using var request = new HttpRequestMessage(HttpMethod.Get, query.Length == 0 ? "me/events" : $"me/events?{query}");
        string body;
        try
        {
            using var response = await SendAsync(request, cancellationToken).ConfigureAwait(false);
            body = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        }
        catch (HubException e) when (e.Status == HttpStatusCode.Gone)
        {
            using var gone = JsonDocument.Parse(e.Body);
            throw new ReplayUnavailableException(gone.RootElement.GetProperty("earliest_seq").GetInt64(), gone.RootElement.GetProperty("earliest_at").GetInt64());
        }
        try
        {
            return JsonSerializer.Deserialize<List<HubEvent>>(body, WavvonJson.Options) ?? throw new JsonException("null");
        }
        catch (JsonException e)
        {
            throw new WavvonException("GET /me/events answered without an array of hub events", e);
        }
    }

    /// <summary>
    /// One unauthenticated request to any hub (a home hub of this program, or this one), with the same
    /// retry rules; <paramref name="quick"/> gives up after two attempts. Returns the body of a 2xx
    /// answer, <see langword="null"/> when empty; any other status throws <see cref="HubException"/>.
    /// </summary>
    internal async Task<string?> HubCallAsync(string hub, HttpMethod method, string path, object? body, bool quick, CancellationToken cancellationToken)
    {
        var url = new Uri(new Uri(hub.TrimEnd('/') + "/"), path);
        var retry = quick ? _options.Retry with { MaxAttempts = Math.Min(_options.Retry.MaxAttempts, 2) } : _options.Retry;
        using var response = await RetryPolicy.SendAsync(
            ct =>
            {
                var request = new HttpRequestMessage(method, url);
                if (body is not null)
                {
                    request.Content = WavvonJson.Content(body);
                }
                return _transport.SendAsync(request, ct);
            },
            retry,
            Random.Shared.NextDouble,
            RetryPolicy.RepeatsAfterLoss(method),
            cancellationToken).ConfigureAwait(false);
        var text = await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false);
        if (!response.IsSuccessStatusCode)
        {
            throw new HubException(response.StatusCode, text);
        }
        return text.Length == 0 ? null : text;
    }

    /// <summary>
    /// Joins the channel's voice room on a socket of its own with this device's key record and control
    /// chain, and opens the audio session. One room per client: the hub allows one per identity. Voice
    /// keys are wrapped to device keys, so this needs a <see cref="ProgramIdentity"/> whose home hub is
    /// named (<see cref="Devices.PublishHomeHubsAsync"/>); the device key is published here if it was
    /// not yet (<see cref="Devices.EnsurePublishedAsync"/>). Needs the hub capabilities
    /// <c>channels.voice</c>, <c>voice.webrtc</c> and <c>voice.devicekeys</c>.
    /// </summary>
    /// <exception cref="NoIdentityControlException">The client signs in with a bare key.</exception>
    /// <exception cref="NoHomeHubException">The identity has no home hub yet.</exception>
    /// <exception cref="UnsupportedByHubException">The hub lacks one of them.</exception>
    /// <exception cref="VoiceException">The hub refused the join, or the audio session did not open.</exception>
    public async Task<Voice> JoinVoiceAsync(string channelId, CancellationToken cancellationToken = default)
    {
        await RequireCapabilityAsync("channels.voice", cancellationToken).ConfigureAwait(false);
        // Voice transport v3: a hub without it speaks only WebTransport.
        await RequireCapabilityAsync("voice.webrtc", cancellationToken).ConfigureAwait(false);
        // Keys are wrapped to the device that joined.
        await RequireCapabilityAsync("voice.devicekeys", cancellationToken).ConfigureAwait(false);
        if (Identity is not ProgramIdentity)
        {
            throw new NoIdentityControlException();
        }
        // Without a record nobody wraps a voice key to this program and it cannot unwrap theirs: it
        // would be deaf and mute.
        var record = await Devices.EnsurePublishedAsync(cancellationToken).ConfigureAwait(false);
        // A socket of its own: the hub ties the room to the connection.
        var voice = new Voice(this, Connect(), channelId, record);
        try
        {
            await voice.StartAsync(cancellationToken).ConfigureAwait(false);
        }
        catch
        {
            await voice.ShutdownAsync().ConfigureAwait(false);
            throw;
        }
        return voice;
    }

    /// <inheritdoc/>
    public void Dispose()
    {
        Devices.Dispose();
        _http.Dispose();
        _transport.Dispose();
    }

    // A single-use ticket keeps the session token out of URLs, and so out of
    // proxy logs. An older hub only takes the token, and a ticket request that
    // fails falls back to it: the socket then answers 401 and the stream
    // re-authenticates as before.
    private async Task<string> SocketQueryAsync(Session session, CancellationToken cancellationToken)
    {
        if (await HasCapabilityAsync("ws.ticket", cancellationToken).ConfigureAwait(false))
        {
            try
            {
                var got = await Rest.Ws.Ticket.PostAsync(cancellationToken: cancellationToken).ConfigureAwait(false);
                if (!string.IsNullOrEmpty(got?.Ticket))
                {
                    return "ticket=" + Uri.EscapeDataString(got.Ticket);
                }
            }
            catch (Exception) when (!cancellationToken.IsCancellationRequested)
            {
            }
        }

        return "token=" + Uri.EscapeDataString(session.Token);
    }

    private async Task<WebSocket> ConnectSocketAsync(CancellationToken cancellationToken)
    {
        var session = await LoginAsync(cancellationToken).ConfigureAwait(false);
        var url = new UriBuilder(new Uri(_hubUrl, "ws"))
        {
            Scheme = _hubUrl.Scheme == Uri.UriSchemeHttps ? "wss" : "ws",
            Query = await SocketQueryAsync(session, cancellationToken).ConfigureAwait(false),
        };
        var socket = new ClientWebSocket();
        try
        {
            await socket.ConnectAsync(url.Uri, cancellationToken).ConfigureAwait(false);
            return socket;
        }
        catch
        {
            socket.Dispose();
            throw;
        }
    }

    private Task<Session> ReloginAsync(string? staleToken, CancellationToken cancellationToken)
    {
        lock (_gate)
        {
            // Someone else already replaced the token this caller saw fail.
            if (_session is { } current && current.Token != staleToken)
            {
                return Task.FromResult(current);
            }
            _loggingIn ??= LoginOnceAsync();
            // One caller giving up must not cancel the login the others share.
            return _loggingIn.WaitAsync(cancellationToken);
        }
    }

    private async Task<Session> LoginOnceAsync()
    {
        await Task.Yield();
        SetState(SessionState.Authenticating);
        try
        {
            var session = await WavvonAuth.AuthenticateAsync(
                _transport, _hubUrl, _options.Identity, _options.InviteCode, _options.Certifications, _options.Retry,
                CancellationToken.None).ConfigureAwait(false);
            _session = session;
            SetState(SessionState.Ready);
            return session;
        }
        catch
        {
            _session = null;
            SetState(SessionState.SignedOut);
            throw;
        }
        finally
        {
            lock (_gate)
            {
                _loggingIn = null;
            }
        }
    }

    private void SetState(SessionState state)
    {
        lock (_gate)
        {
            if (_state == state)
            {
                return;
            }
            _state = state;
        }
        StateChanged?.Invoke(this, state);
    }

    private async Task<HttpResponseMessage> SendWithSessionAsync(HttpRequestMessage request, CancellationToken cancellationToken)
    {
        var content = request.Content is null ? null : await request.Content.ReadAsByteArrayAsync(cancellationToken).ConfigureAwait(false);

        Task<HttpResponseMessage> SendAsync(string token) =>
            RetryPolicy.SendAsync(
                ct => _transport.SendAsync(Copy(request, content, token), ct),
                _options.Retry,
                Random.Shared.NextDouble,
                RetryPolicy.RepeatsAfterLoss(request.Method),
                cancellationToken);

        var session = await LoginAsync(cancellationToken).ConfigureAwait(false);
        var response = await SendAsync(session.Token).ConfigureAwait(false);
        if (response.StatusCode == HttpStatusCode.Unauthorized)
        {
            response.Dispose();
            session = await ReloginAsync(session.Token, cancellationToken).ConfigureAwait(false);
            response = await SendAsync(session.Token).ConfigureAwait(false);
        }
        if (!response.IsSuccessStatusCode)
        {
            using (response)
            {
                throw new HubException(response.StatusCode, await response.Content.ReadAsStringAsync(cancellationToken).ConfigureAwait(false));
            }
        }
        return response;
    }

    /// <summary>A request can only be sent once, so every attempt sends a copy.</summary>
    private static HttpRequestMessage Copy(HttpRequestMessage request, byte[]? content, string token)
    {
        var copy = new HttpRequestMessage(request.Method, request.RequestUri) { Version = request.Version, VersionPolicy = request.VersionPolicy };
        foreach (var header in request.Headers)
        {
            copy.Headers.TryAddWithoutValidation(header.Key, header.Value);
        }
        copy.Headers.Authorization = new AuthenticationHeaderValue("Bearer", token);
        if (content is not null)
        {
            copy.Content = new ByteArrayContent(content);
            foreach (var header in request.Content!.Headers)
            {
                copy.Content.Headers.TryAddWithoutValidation(header.Key, header.Value);
            }
        }
        return copy;
    }

    /// <summary>Routes the HttpClient (and so the generated client) through the session.</summary>
    private sealed class SessionHandler(WavvonClient client) : HttpMessageHandler
    {
        protected override Task<HttpResponseMessage> SendAsync(HttpRequestMessage request, CancellationToken cancellationToken) =>
            client.SendWithSessionAsync(request, cancellationToken);
    }
}
