const SESSION_KEY = "qm_session_v3";
const LEGACY_DEVICE_KEY = "qm_outlook_device_id_v3";
const LEGACY_CLAIM_KEY = "qm_outlook_legacy_device_claimed_by_v3";

function hasOfficeRuntimeStorage() {
  return typeof OfficeRuntime !== "undefined" && OfficeRuntime?.storage?.getItem;
}

function randomId(prefix = "d") {
  const bytes = crypto.getRandomValues(new Uint8Array(16));
  return `${prefix}_${Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("")}`;
}

async function persistentGet(key) {
  if (hasOfficeRuntimeStorage()) return OfficeRuntime.storage.getItem(key);
  return localStorage.getItem(key);
}
async function persistentSet(key, value) {
  if (hasOfficeRuntimeStorage()) return OfficeRuntime.storage.setItem(key, value);
  localStorage.setItem(key, value);
}

function accountDeviceKey(orgId,userId){
  return `qm_outlook_device_account_v3_${encodeURIComponent(String(orgId||""))}_${encodeURIComponent(String(userId||""))}`;
}

export async function getDeviceId(orgId="",userId="") {
  const org=String(orgId||"").trim(), user=String(userId||"").trim();
  if(org&&user){
    const account=`${org}|${user}`, key=accountDeviceKey(org,user);
    const existing=String((await persistentGet(key))||"").trim();
    if(existing) return existing;
    const legacy=String((await persistentGet(LEGACY_DEVICE_KEY))||"").trim();
    const claimed=String((await persistentGet(LEGACY_CLAIM_KEY))||"").trim();
    let id;
    if(legacy&&(!claimed||claimed===account)){
      id=legacy;
      await persistentSet(LEGACY_CLAIM_KEY,account);
    }else{
      id=randomId("d");
    }
    await persistentSet(key,id);
    return id;
  }

  const session=await getSession();
  if(session?.deviceId) return String(session.deviceId);
  return String((await persistentGet(LEGACY_DEVICE_KEY))||"").trim();
}

export async function getSession() {
  try {
    const raw = sessionStorage.getItem(SESSION_KEY);
    return raw ? JSON.parse(raw) : { serverBase: "", token: "", user: null, deviceId:"" };
  } catch {
    return { serverBase: "", token: "", user: null, deviceId:"" };
  }
}

export async function setSession(patch) {
  const cur = await getSession();
  const next = { ...cur, ...(patch || {}) };
  sessionStorage.setItem(SESSION_KEY, JSON.stringify(next));
  return next;
}

export async function clearSession() {
  sessionStorage.removeItem(SESSION_KEY);
  return { serverBase: "", token: "", user: null, deviceId:"" };
}

export async function storageGet(key) { return persistentGet(key); }
export async function storageSet(key, value) { return persistentSet(key, value); }
