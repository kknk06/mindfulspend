# MindfulSpend

MindfulSpend is a single-page emotional budgeting app with email/password accounts and PostgreSQL-backed cloud sync.

## Deploy on Render

1. Create a Render **Web Service** from this GitHub repository.
2. Render detects `render.yaml`. Confirm the service settings.
3. Add `DATABASE_URL` in the Render service environment using the Neon **pooled** connection string. Keep it secret; never commit it.
4. Set `JWT_SECRET` to a long random secret (Render can generate it).
5. Deploy. Verify `/api/health` returns `{"ok":true}`.

The server creates the `users` and `user_data` tables automatically at startup.

## Security notes

- Passwords are hashed with bcrypt.
- Authentication uses a 7-day HttpOnly, SameSite=Lax cookie.
- Each account's JSONB data is keyed by its user ID and never selected across users.
- Use HTTPS in production (Render provides it).
- Do not share or commit database credentials.
