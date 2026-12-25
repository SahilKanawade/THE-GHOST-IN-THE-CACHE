# THE GHOST IN THE CACHE

A COOKIES CTF Web Exploitation challenge built with Flask.

## Challenge Information

| Field | Value |
|---|---|
| Challenge ID | WEB-EX-010 |
| Category | Web Exploitation |
| Difficulty | Expert |
| Points | 500 |
| Framework | Flask |
| Database | SQLite |
| Deployment | Docker |

## Project Structure

```text
COOKIES-THE-GHOST-IN-THE-CACHE/
├── app.py
├── requirements.txt
├── Dockerfile
├── docker-compose.yml
├── render.yaml
├── README.md
├── challenge/
│   └── README.md
└── tests/
    └── test_app.py
```

## Local Setup

Create a virtual environment:

```powershell
py -3 -m venv .venv
```

Install dependencies:

```powershell
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
```

Configure environment variables:

```powershell
$env:CTF_FLAG="COOKIES{REPLACE_WITH_ORGANIZER_FLAG}"
$env:DB_PATH="data/ghost_cache.db"
```

Replace the placeholder with the actual organizer-approved flag. Never commit the actual flag.

Start the application:

```powershell
.\.venv\Scripts\python.exe app.py
```

Application: http://127.0.0.1:5000

Health check: http://127.0.0.1:5000/health

## Run Tests

```powershell
.\.venv\Scripts\python.exe -m pytest tests -v
```

## Docker Deployment

Configure the flag:

```powershell
$env:CTF_FLAG="COOKIES{REPLACE_WITH_ORGANIZER_FLAG}"
```

Build and start:

```powershell
docker compose up --build
```

## Render Deployment

1. Push the project to GitHub.
2. Open the Render Dashboard.
3. Select **New → Blueprint**.
4. Connect the GitHub repository.
5. Review the resources defined in `render.yaml`.
6. Set `CTF_FLAG` to the organizer-approved flag.
7. Deploy the service.
8. Verify the `/health` endpoint.

## Security Notice

This application intentionally contains a cache-poisoning vulnerability for authorized CTF practice.

Do not use it as a production reporting service.

## License

Created for educational and authorized cybersecurity CTF activities.
