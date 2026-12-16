import { faFileArrowUp } from "@fortawesome/free-solid-svg-icons";
import { FontAwesomeIcon } from "@fortawesome/react-fontawesome";
import { Alert, Box, Button, Container, Paper, Stack } from "@mui/material";
import { useRef, useState } from "react";
import type { ChangeEvent } from "react";

const MAX_UPLOAD_BYTES = 10 * 1024 * 1024;

export default function Home() {
  const inputRef = useRef<HTMLInputElement>(null);
  const [text, setText] = useState<string | null>(null);
  const [error, setError] = useState("");
  const [uploading, setUploading] = useState(false);

  async function upload(event: ChangeEvent<HTMLInputElement>) {
    const file = event.currentTarget.files?.[0];
    event.currentTarget.value = "";
    if (!file) return;

    setText(null);
    if (file.size > MAX_UPLOAD_BYTES) {
      setError("Upload exceeds the 10 MiB file limit.");
      return;
    }

    setError("");
    setUploading(true);

    const body = new FormData();
    body.append("file", file);
    try {
      const response = await fetch("/api/upload", {
        method: "POST",
        headers: { "X-Quilter-Upload": "1" },
        mode: "same-origin",
        credentials: "omit",
        redirect: "error",
        cache: "no-store",
        body,
      });
      const result = await response.json();
      if (!response.ok) {
        setError(result.error ?? "Could not upload the file.");
        return;
      }
      setText(result.text);
    } catch {
      setError("Could not upload the file.");
    } finally {
      setUploading(false);
    }
  }

  return (
    <Container component="main" maxWidth="md" sx={{ py: 4 }}>
      <Stack spacing={2} alignItems="flex-start">
        <input
          ref={inputRef}
          type="file"
          accept=".json,application/json"
          onChange={upload}
          hidden
        />
        <Button
          variant="contained"
          startIcon={<FontAwesomeIcon icon={faFileArrowUp} />}
          onClick={() => inputRef.current?.click()}
          disabled={uploading}
        >
          {uploading ? "Uploading…" : "Upload JSON"}
        </Button>
        {error && <Alert severity="error">{error}</Alert>}
        {text !== null && (
          <Paper variant="outlined" sx={{ width: "100%", p: 2 }}>
            <Box component="pre" sx={{ m: 0, whiteSpace: "pre-wrap", overflowWrap: "anywhere" }}>
              {text}
            </Box>
          </Paper>
        )}
      </Stack>
    </Container>
  );
}
