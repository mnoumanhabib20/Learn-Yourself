# LearnYourself

An offline-first academic study workspace with Firebase Authentication, Firestore realtime sync, and user-provided AI API keys (Gemini by default, or any custom HTTPS provider).

## Live Deployment on GitHub Pages

This repository includes a GitHub Actions workflow (`.github/workflows/deploy.yml`) that builds the static bundle into `dist/` and publishes it to GitHub Pages automatically on every push to `main` or `master`.

### One-time repository setup

1. In your GitHub repository, open **Settings → Pages**.
2. Under **Build and deployment → Source**, select **GitHub Actions**.
3. Push to `main` (or run the **Deploy LearnYourself to GitHub Pages** workflow manually from the **Actions** tab).
4. In the **Firebase Console → Authentication → Settings → Authorized domains**, add your GitHub Pages domain (for example `<your-username>.github.io`) so Email/Password and Google Sign-In work on the live URL.

## Local Development

```bash
npm install
npm run dev
```

Open `http://localhost:3000`.

### Build Static Bundle Locally

```bash
npm run build
```

Outputs `dist/index.html`, `dist/404.html`, `dist/firebase-applet-config.json`, and `dist/.nojekyll`.
