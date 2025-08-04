---
author: Alex Sofroniev
---

# Zero-Knowledge Authentication & Multi-Device Sync Demo

A complete implementation of Zero-Knowledge Authentication & Multi-Device Sync built with Vite + React.

## Features

- Real AES-256-GCM encryption/decryption
- PBKDF2 key derivation with 100,000 iterations
- Emails are hashed for indexing + encrypted for storage
- Timestamps and activity data are encrypted
- Client creates auth hash + encryption key from email and password
- Only encrypted hashes stored on server (no plaintext data)
- Client recreates hash from email and password for verification
- Same email and password derives same encryption key on any device

## Setup

```bash
npm install
npm run dev