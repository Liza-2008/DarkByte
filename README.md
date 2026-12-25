# DarkByte — GenAI-assisted fraudulent APK analysis

Upload an APK → 9-stage pipeline → 0-100 risk score, severity band, dashboard and PDF investigation report.

```
React (Vite + Bootstrap)  ──/api──►  FastAPI  ──►  9-stage pipeline (background worker)
                                         │            1 Unpack (androguard + apktool + jadx)
                                         │            2 Feature extraction (5 streams)
                                         │            3 Static ML (permissions, embeddings, GNN, URLs)
                                         │            4 Dynamic sandbox (Android emulator + Frida)
                                         │            5 Brand impersonation (similarity + vision LLM)
                                         │            6 GenAI reasoning (Claude / Gemini, JSON only)
                                         │            7 Risk score (weighted / meta-learner + SHAP)
                                         │            8 Fraud network (indexed indicator matching)
                                         │            9 PDF report + CERT-In export
                                         ▼
                                   PostgreSQL (analyses + indicators)
```

Every ML component works **before** you train anything: it falls back to a
heuristic and the report's "Models used" table says so. Train real models
later with `backend/training/` (see `backend/training/README.md`).

---

## Setup (Windows; Linux/macOS commands are the same apart from venv activation)

### 1. Install the tools
| Tool | Why | Get it |
|---|---|---|
| Python 3.11 or 3.12 | backend | python.org (tick "Add to PATH") |
| Node.js 20+ | frontend | nodejs.org |
| Java 17+ | apktool, jadx | adoptium.net |
| apktool | resources/smali | apktool.org → put `apktool.bat` + `apktool.jar` in a folder on PATH |
| jadx | Java source for the code viewer | github.com/skylot/jadx/releases → unzip, add `bin` to PATH |
| Android Studio | emulator + `adb` | developer.android.com/studio; add `...\Android\Sdk\platform-tools` to PATH |
| Docker Desktop | PostgreSQL | docker.com (or install PostgreSQL directly) |

Check: `python --version`, `node -v`, `java -version`, `apktool --version`, `jadx --version`, `adb version`.

### 2. Database
```
cd darkbyte
docker compose up -d db
```
(Skip this to use SQLite — just leave `DATABASE_URL` empty in `.env`.)

### 3. Backend
```
cd backend
python -m venv .venv
.venv\Scripts\activate            # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
copy .env.example .env            # Linux/macOS: cp .env.example .env
```
Open `.env` and set `ANTHROPIC_API_KEY` (or `LLM_PROVIDER=gemini` + `GEMINI_API_KEY`).
Without a key the GenAI parts use template text.

Run it:
```
uvicorn app.main:app --reload --port 8000
```
Open http://localhost:8000/api/health — it shows which tools/models were found.

Optional deep models (CodeBERT, GNN, Transformer):
```
pip install torch --index-url https://download.pytorch.org/whl/cpu     # or the CUDA wheel
pip install torch-geometric transformers
```
then set `EMBEDDING_BACKEND=codebert` in `.env`.

### 4. Frontend
```
cd frontend
npm install
npm run dev
```
Open http://localhost:5173 and upload an APK. Stage 4 will say "skipped" until step 5 is done.

### 5. Dynamic sandbox (emulator + Frida)
1. Android Studio → **Device Manager → Create device** → Pixel 6 → system image tab **x86 Images** →
   pick **API 30 or 31, x86_64, "Google APIs"** (NOT "Google Play" — those block `adb root`). Finish.
2. Start the emulator. `adb devices` should list `emulator-5554`.
3. With the backend venv active:
   ```
   python scripts/setup_emulator.py
   ```
   It downloads the matching frida-server, roots the emulator and starts Frida.
   **Run it again after every emulator restart.**
4. Recommended: in the emulator take a snapshot (… → Snapshots → Take snapshot) of this clean state and
   restore it every few analyses.
5. Refresh the dashboard — the "Sandbox" badge turns green. Upload an APK again; Stage 4 now runs
   (≈ `SANDBOX_DURATION_SEC`, default 90 s): installs the app, enables its accessibility/notification/admin
   components, injects a fake bank OTP SMS, clicks through the UI, captures screens and logs every hooked API.

### 6. Brand reference library (for Stage 5)
For each bank in `backend/reference/brands/<bank>/`:
- check `packages` in `brand.json` against the Play Store URL (`?id=...`)
- add `icon.png` and `screens/splash.png`, `login.png`, `home.png` captured from the **genuine** app
  (install it on the emulator, use the emulator's screenshot button)
- analyse the genuine APK once in DarkByte and copy its certificate SHA-256 into `cert_sha256`
  (this lets DarkByte flag repackaged clones)

Add a new bank by copying a folder.

### 7. Train the models
See `backend/training/README.md` (dataset folder layout + 7 commands). Restart the backend afterwards.

### 8. Tests
```
cd backend
pip install pytest
python -m pytest -q tests
```

---

## Safety
- Analyse samples only on the emulator, ideally inside a VM. Never connect your own phone as `SANDBOX_DEVICE`.
- Do not sign into real accounts on the sandbox emulator.
- The emulator has internet, so malware may contact its real C2 — that is what lets the sandbox record it.
  If your college network forbids that, run on a separate network.
- Store samples as password-protected zips (password `infected` is the convention).

## Project layout
```
backend/app/main.py                 REST API
backend/app/pipeline/               orchestrator (9 stages), unpacking, CLI wrappers
backend/app/features/               permissions, code embeddings, call-graph GNN, strings/URLs
backend/app/dynamic/                Frida hooks (JS), emulator driver, sequence Transformer
backend/app/visual/brand.py         brand-impersonation check
backend/app/genai/                  Claude/Gemini client + prompts
backend/app/scoring/risk.py         weighted ensemble / meta-learner + SHAP
backend/app/network/correlation.py  fraud-network indicators + graph
backend/app/report/                 PDF + CERT-In / Cyber Crime Portal export
backend/training/                   dataset builder + all training scripts
backend/scripts/setup_emulator.py   frida-server installer
frontend/src/                       React dashboard
```
