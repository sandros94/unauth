import { createNitro } from "nitro/builder";

// Module setup writes #unauth/server declarations without building or starting the app.
const nitro = await createNitro();
await nitro.close();
