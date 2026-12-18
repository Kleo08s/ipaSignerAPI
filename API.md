## API

### `POST /sign`

`multipart/form-data` form with these fields:

| Field | Type | Description |
|---|---|---|
| `ipa` | file | The app to sign (`.ipa`) |
| `mobileprovision` | file | The provisioning profile (`.mobileprovision`) |
| `p12` | file | The certificate (`.p12`) |
| `password` | text | Password of the `.p12` |

```bash
curl -X POST https://sign.example.com/sign \
  -F ipa=@app.ipa \
  -F mobileprovision=@profile.mobileprovision \
  -F p12=@cert.p12 \
  -F 'password=your-password'
```

`200` response:

```json
{
  "id": "0b6c0d3e-....",
  "installUrl": "itms-services://?action=download-manifest&url=https%3A%2F%2Fsign.example.com%2Fmanifest%2F0b6c0d3e-....plist",
  "installPage": "https://sign.example.com/install/0b6c0d3e-....",
  "manifestUrl": "https://sign.example.com/manifest/0b6c0d3e-....plist",
  "ipaUrl": "https://sign.example.com/files/0b6c0d3e-..../signed.ipa",
  "expiresAt": "2026-11-22T15:00:00.000Z"
}
```

Open `installPage` (or `installUrl`) in Safari on an iPhone or iPad to install the app.

Errors (`{"error": "..."}`):

| Code | Cause |
|---|---|
| `400` | Missing field, wrong extension, invalid IPA, wrong p12 password or unreadable p12 |
| `413` | A file exceeds the configured limit |
| `422` | Signing failed (the message contains zsign's output) |
| `429` | Rate limit exceeded (per IP or global) |

### `POST /p12/verify`

Send a `multipart/form-data` request with the `.p12` and its `password`. The endpoint does not change or return the certificate. It responds with `{"valid":true}` for a correct password or `{"valid":false}` for an incorrect password.

```bash
curl --fail-with-body -X POST https://sign.example.com/p12/verify \
  -F 'p12=@cert.p12' \
  --form-string 'password=your-password'
```

Invalid or unreadable P12 files return `400`; a file over `MAX_P12_MB` returns `413`; rate limit exceeded returns `429`.

### `POST /p12/change-password`

Send a `multipart/form-data` request with the `.p12`, its current `password`, and the non-empty `newPassword`. The endpoint checks the current password and responds with the updated P12 file as `cert.p12`. The uploaded and generated files are removed after the response completes.

```bash
curl --fail-with-body -X POST https://sign.example.com/p12/change-password \
  -F 'p12=@cert.p12' \
  --form-string 'password=current-password' \
  --form-string 'newPassword=new-password' \
  --output cert-new.p12
```

The response is the P12 file itself (not JSON). A wrong current password, invalid file, or missing field returns `400`; a file over `MAX_P12_MB` returns `413`; rate limit exceeded returns `429`.

### Other endpoints

| Method | Path | Description |
|---|---|---|
| `GET` | `/install/:id` | Page with the install button |
| `GET` | `/manifest/:id.plist` | OTA manifest used by iOS |
| `GET` | `/files/:id/signed.ipa` | Download the signed IPA |
| `GET` | `/health` | Healthcheck |
| `POST` | `/p12/verify` | Check whether a P12 password is correct |
| `POST` | `/p12/change-password` | Validate the current P12 password and return a P12 protected by a new password |

The `id` values are random UUIDs; after `CLEANUP_MINUTES` the endpoints return `404`.