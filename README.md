# Quilter Collaborative Scaffold

## Development

Run from the project root.

```sh
docker compose up --build
```

Open [http://localhost:5173](http://localhost:5173) and choose a JSON file. Flask
validates the upload and returns its text for display on the same page. Uploads
must be UTF-8 and fit within the 10 MiB file limit.

Vite applies changes in `frontend/src/` as you edit. Flask restarts when Python
source under `backend/` changes. Rebuild with the same command after updating
dependencies. Set `FRONTEND_PORT` or `BACKEND_PORT` to change the host ports
from 5173 or 8080.
