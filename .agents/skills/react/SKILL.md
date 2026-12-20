---
name: react
description: >-
  Use when building, optimizing, styling, reviewing, or testing React 19 +
  TypeScript frontends, Vite bundles, accessible UI controls, state/data
  fetching, or browser-side token and CSP security.
---

# React 19 & Strict TypeScript Frontend Engineering

Follow React 19, strict TypeScript, Vercel `react-best-practices`, and offline-safe CSP patterns.

## Eliminating Async Waterfalls & Fetch Discipline

- Execute independent data loads concurrently with `Promise.all(...)` rather than sequential `await` chains.
- Defer `await` into the specific branch that consumes the data; return early on client-side validation failures before issuing network calls.
- Cancel or bound in-flight requests with `AbortSignal.timeout(...)` / `AbortController` and clean up effects on unmount.
- Guard every `fetch` call for Bearer-authenticated local/same-origin APIs:
  - `mode: "same-origin"`, `credentials: "omit"`, `redirect: "error"`, `cache: "no-store"`.
  - Never expose raw server error bodies in thrown `Error` messages; map HTTP status codes to fixed, safe UI error strings (`401`, `403`, `409`, `422`, `429`).

## React 19 & Rendering Performance

- Keep components small, pure, and compiler-friendly rather than scattering premature `useMemo`, `useCallback`, or `React.memo` wrappers; memoize only when profiling proves reference stability or heavy derivation matters.
- Use React 19 primitives where appropriate: `useActionState` / `useFormStatus` for form mutations and pending states, `use()` with `<Suspense>` for promise/context unwrapping, and `useId()` for unique accessible label/input IDs.
- Keep state local to the subtree that changes; derive filtered/sorted views during render rather than duplicating state in `useEffect`.
- Use `Map` / `Set` for repeated lookups instead of nested `Array.find` scans inside renders.
- Use native HTML `<dialog>` via `ref.current?.showModal()` in `useEffect`, paired with `onCancel` (handling Escape) and explicit close buttons, rather than fragile div-based modal overlays.
- Always guard string indexing and dynamic lookups (`value ? ... : ""`, `Number.isFinite(v)`). Never merge unrelated tool/metric dictionaries blindly when nullable fields can overwrite prior measurements.

## TypeScript Strictness & Bundle Hygiene

- Enforce `"strict": true`, `"noUnusedLocals": true`, `"noUnusedParameters": true` (and `"noUncheckedIndexedAccess": true` for new apps) in `tsconfig.json`. Avoid `any` and unsafe casts.
- Avoid pulling large barrel modules when deep imports reduce bundle size.
- Bundle all assets, icons (`lucide-react` tree-shaken imports), and fonts (`@fontsource-variable/*`) locally in Vite so strict CSP (`default-src 'self'`) and air-gapped environments work with zero external requests.
- For browser-level HTML/CSS/DOM features (dialogs, tables, forms, accessibility, CWV), consult `modern-web-guidance` first when available.

## Client Token & Auth Hygiene

- Never accept or retain bearer tokens in URL query parameters (`?token=...`); if a one-time URL `#fragment` token is supported, extract it once on load and immediately strip both hash and query tokens via `history.replaceState(null, "", ...)`.
- Keep high-privilege local tokens in React component state (memory-only, cleared on reload/logout and `401`/`403` responses) rather than `localStorage` or cookies unless persistent sessions are explicitly required.
- Use `autoComplete="off"`, `spellCheck="false"`, and `type="password"` for token entry fields; clear credential inputs immediately upon submit.

## Verification

Run unit tests, formatting, strict type checks, and production build checks (skip `vite build` during read-only reviews):

```sh
cd dashboard
npm test
npm run format:check
./node_modules/.bin/tsc -p tsconfig.json --noEmit
npm run build
```

Verify responsive layout (`document.documentElement.scrollWidth <= window.innerWidth` at desktop `1280x900` and mobile `375x800`), zero console/page errors, and zero outbound requests outside `127.0.0.1` in headless Playwright tests.
