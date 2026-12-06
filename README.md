# Local API key honeytokens

A dependency-free Python prototype for creating decoy API keys, recording where they are planted, and detecting their use. Requires Python 3.9 or newer.

Start the local server from this directory:

```sh
python3 app.py
```

Open **http://127.0.0.1:8000/** in your browser. Create a token in the dashboard and copy it immediately; the raw key is shown only once. 
Use **Test detection** in the dashboard to simulate someone using it. The alert appears below, and you can revoke the token from the registry. Currently, 

The planting location is a record you enter; the app does not automatically write or scan files. Refresh the dashboard to see attempts made outside the page.

You can also create a token directly through the API (copy the returned token now; it cannot be retrieved later):

```sh
curl -X POST http://127.0.0.1:8000/tokens -H 'Content-Type: application/json' -d '{"name":"demo repository","location":"demo/.env"}'
```

Place the returned token in your simulated repository or configuration file. You can simulate an attempt to use it against the local endpoint:

```sh
curl -i http://127.0.0.1:8000/use -H 'Authorization: Bearer YOUR_TOKEN_HERE' -X POST
curl http://127.0.0.1:8000/alerts
curl http://127.0.0.1:8000/tokens
curl -X POST http://127.0.0.1:8000/tokens/1/revoke
```

Run tests with `python3 -m unittest discover -s tests`.
