# Local API key honeytokens

A dependency-free Python prototype for creating decoy API keys, recording where they are planted, and detecting their use. Requires Python 3.9 or newer.

Start the local server from this directory:

```sh
python3 app.py
```

Open **http://127.0.0.1:8000/** in your browser. Create a token in the dashboard and copy it immediately; the raw key is shown only once. For a demo, enter `examples/simulated-repository/config.env.example` as its location, then paste the key into that file. Use **Test detection** in the dashboard to simulate someone using it. The alert appears below, and you can revoke the token from the registry.

The planting location is a record you enter; the app does not automatically write or scan files. Refresh the dashboard to see attempts made outside the page.

You can also create a token directly through the API (copy the returned token now; it cannot be retrieved later):

```sh
curl -X POST http://127.0.0.1:8000/tokens -H 'Content-Type: application/json' -d '{"name":"demo repository","location":"demo/.env"}'
```

Place the returned token in your simulated repository or configuration file. Simulate an attempt to use it against the local endpoint:

```sh
curl -i http://127.0.0.1:8000/use -H 'Authorization: Bearer YOUR_TOKEN_HERE' -X POST
curl http://127.0.0.1:8000/alerts
curl http://127.0.0.1:8000/tokens
curl -X POST http://127.0.0.1:8000/tokens/1/revoke
```

Every use attempt returns 401; recognized tokens create an alert, including after revocation. The registry stores a SHA-256 digest, not the raw key. Tokens use 256 bits of random input. Alerts record the local connection's source IP, time, and registered planting location. Revocation marks a token retired while retaining its detection history. Delete `honeytokens.db` to reset the prototype.

This is a local demonstration: management endpoints have no authentication, and only requests sent to `/use` are detected. It does not detect arbitrary use against real API providers. Do not expose the server to a network or use real credentials as decoys.

Run tests with `python3 -m unittest discover -s tests`.
