import { faFileArrowUp } from "@fortawesome/free-solid-svg-icons";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { Alert, Box, Button, Container, Link, Paper, Stack, TextField, Typography } from "@mui/material";
import { useRef, useState } from "react";

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export default function Home() {
  const inputRef = useRef<HTMLInputElement>(null);
  const [draft, setDraft] = useState("");
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);

  async function validate(source: string | File) {
    setText(null);
    setError("");
    const size = typeof source === "string" ? new Blob([source]).size : source.size;
    if (size > MAX_UPLOAD_BYTES) {
      setError("JSON exceeds the 10 MiB limit.");
      return;
    }

    const headers = new Headers({ "X-Quilter-Upload": "1" });
    let body: string | FormData;
    if (typeof source === "string") {
      headers.set("Content-Type", "application/json");
      body = source;
    } else {
      body = new FormData();
      body.append("file", source);
    }

    setUploading(true);
    try {
      const response = await fetch("/api/upload", {
        method: "POST",
        headers,
        mode: "same-origin",
        credentials: "same-origin",
        redirect: "error",
        cache: "no-store",
        body,
      });
      const result = await response.json();
      if (!response.ok || typeof result.text !== "string") {
        setError(result.error ?? "Could not validate JSON.");
        return;
      }
      setText(result.text);
    } catch {
      setError("Could not reach the API. Check that both services are running and refresh the preview.");
    } finally {
      setUploading(false);
    }
  }

  return (
    <Container component="main" maxWidth="md" sx={{ py: { xs: 3, sm: 6 } }}>
      <Stack spacing={3}>
        <Stack direction="row" justifyContent="space-between" alignItems="center">
          <Typography component="h1" variant="h4" fontWeight={600}>Validate JSON</Typography>
          <Link href="/api" target="_blank" rel="noopener noreferrer">API guide</Link>
        </Stack>
        <Paper variant="outlined" sx={{ p: { xs: 2, sm: 3 } }}>
          <Stack spacing={2}>
            <TextField
              label="JSON text"
              placeholder={'{\n  "title": "Sample project data"\n}'}
              multiline
              rows={10}
              value={draft}
              onChange={(event) => {
                setDraft(event.target.value);
                setError("");
                setText(null);
              }}
              disabled={uploading}
              helperText="Type or paste JSON, or upload a file. Maximum size 10 MiB."
              slotProps={{
                inputLabel: { shrink: true },
                htmlInput: { spellCheck: false, autoCapitalize: "off" },
                input: { sx: { fontFamily: "monospace", lineHeight: 1.6 } },
              }}
            />
            <input
              ref={inputRef}
              type="file"
              accept=".json,application/json"
              onChange={(event) => {
                const file = event.currentTarget.files?.[0];
                event.currentTarget.value = "";
                if (file) void validate(file);
              }}
              hidden
            />
            <Stack direction={{ xs: "column", sm: "row" }} spacing={1.5}>
              <Button variant="contained" disabled={uploading || !draft.trim()}
                onClick={() => validate(draft)}>
                {uploading ? "Validating…" : "Validate JSON"}
              </Button>
              <Button variant="outlined" startIcon={<FontAwesomeIcon icon={faFileArrowUp} />}
                onClick={() => inputRef.current?.click()} disabled={uploading}>
                Upload file
              </Button>
            </Stack>
          </Stack>
        </Paper>
        {error && <Alert severity="error">{error}</Alert>}
        {text !== null && (
          <Paper variant="outlined">
            <Alert severity="success" role="status">Valid JSON</Alert>
            <Box component="pre" sx={{ m: 0, p: 2, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {text}
            </Box>
          </Paper>
        )}
      </Stack>
    </Container>
  );
}
