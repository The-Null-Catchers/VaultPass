import {defineConfig} from "@playwright/test";
// E2E_API_PORT, E2E_WEB_PORT and E2E_DB let the suite run beside other local services. With the
// defaults, outside CI, Playwright reuses anything already listening on ports 8000 and 3000.
const apiPort=Number(process.env.E2E_API_PORT||8000);
const webPort=Number(process.env.E2E_WEB_PORT||3000);
const db=process.env.E2E_DB||"/tmp/vaultpass-e2e.db";
const web=`http://localhost:${webPort}`;
export default defineConfig({
  testDir:"./e2e", timeout:180000, workers:1, reporter:"list",
  // E2E_RECORD=1 (local only, never CI) records a video of every test and slows each action so the steps are visible.
  use:{baseURL:web,viewport:{width:1440,height:1000},
    ...(process.env.E2E_RECORD==="1"?{video:{mode:"on" as const,size:{width:1280,height:890}},launchOptions:{slowMo:300}}:{})},
  webServer:[
    {command:"python -c 'import os; from app.models import Base; from app.db import engine; Base.metadata.create_all(engine); import app.main as main; from app.security import rate_limit; main.app.dependency_overrides[rate_limit]=lambda:None; main.account_rate_limit=lambda _:None; import uvicorn; uvicorn.run(main.app,host=\"127.0.0.1\",port=int(os.environ[\"E2E_API_PORT\"]),access_log=False)'",cwd:"../backend",port:apiPort,
     env:{DATABASE_URL:`sqlite:///${db}`,E2E_API_PORT:String(apiPort),ALLOWED_ORIGINS:JSON.stringify([web]),PUBLIC_WEB_URL:web,WEBAUTHN_ORIGIN:web},reuseExistingServer:!process.env.CI,timeout:120000},
    {command:`npm run dev -- --hostname 127.0.0.1 --port ${webPort}`,port:webPort,env:{API_INTERNAL_URL:`http://127.0.0.1:${apiPort}`},reuseExistingServer:!process.env.CI,timeout:120000}
  ]
});
