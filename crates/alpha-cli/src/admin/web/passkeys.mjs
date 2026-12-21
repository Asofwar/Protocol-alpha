// Transport and UI stay with the caller. Only browser WebAuthn runs here.
export function supported() {
  const api=globalThis.navigator?.credentials;
  return globalThis.isSecureContext===true && globalThis.location?.protocol==="https:" &&
    !location.port && typeof globalThis.PublicKeyCredential==="function" &&
    typeof api?.create==="function" && typeof api?.get==="function";
}

function encoded(s) {
  if (typeof s!=="string" || !s.length || s.length>32768 || s.length%4===1 ||
      /[^A-Za-z0-9_-]/.test(s)) throw new TypeError();
  return s;
}

function decode(s) {
  const bytes=atob(encoded(s).replace(/-/g,"+").replace(/_/g,"/"));
  return Uint8Array.from(bytes,c=>c.charCodeAt(0)).buffer;
}

function encode(data) {
  if (!(data instanceof ArrayBuffer || ArrayBuffer.isView(data)) ||
      !data.byteLength || data.byteLength>32768) throw new TypeError();
  const bytes=ArrayBuffer.isView(data) ?
    new Uint8Array(data.buffer,data.byteOffset,data.byteLength) : new Uint8Array(data);
  let raw="";
  for (const b of bytes) raw+=String.fromCharCode(b);
  return btoa(raw).replace(/\+/g,"-").replace(/\//g,"_").replace(/=+$/,"");
}

function options(pk,create) {
  const rp=create ? pk.rp.id : pk.rpId;
  const uv=create ? pk.authenticatorSelection.userVerification : pk.userVerification;
  const field=create ? "excludeCredentials" : "allowCredentials";
  const credentials=pk[field] ?? [];
  if (rp!==location.hostname || uv!=="required" ||
      !Array.isArray(credentials) || (!create && !credentials.length)) throw new TypeError();
  const parse=create ? "parseCreationOptionsFromJSON" : "parseRequestOptionsFromJSON";
  if (typeof PublicKeyCredential[parse]==="function") return PublicKeyCredential[parse](pk);

  // Older Safari versions lack the JSON helpers. Only the fields used by
  // this server carry binary values. Never mutate the original challenge.
  const key={...pk,challenge:decode(pk.challenge)};
  if (create) key.user={...pk.user,id:decode(pk.user.id)};
  key[field]=credentials.map(c=>({...c,id:decode(c.id)}));
  return key;
}

function serialize(result,create) {
  const native=typeof result.toJSON==="function";
  const data=native ? result.toJSON() : result;
  const pack=native ? encoded : encode;
  const rawId=pack(data.rawId);
  if (data.type!=="public-key" || data.id!==rawId) throw new TypeError();
  const source=data.response;
  const response={clientDataJSON:pack(source.clientDataJSON)};
  if (create) {
    response.attestationObject=pack(source.attestationObject);
    const transports=native ? source.transports : source.getTransports?.();
    if (Array.isArray(transports)) response.transports=transports.filter(t=>typeof t==="string");
  } else {
    response.authenticatorData=pack(source.authenticatorData);
    response.signature=pack(source.signature);
    response.userHandle=source.userHandle==null ? null : pack(source.userHandle);
  }
  // No extension outputs or device metadata are needed to verify the proof.
  return {type:"public-key",id:rawId,rawId,response,clientExtensionResults:{}};
}

function cancelled() {
  return new DOMException("Подтверждение отменено или время ожидания истекло.","AbortError");
}

async function request(start,signal,create) {
  if (signal?.aborted) throw cancelled();
  if (!supported()) throw new Error("Для ключей доступа откройте панель по HTTPS в браузере с WebAuthn.");
  let abort;
  try {
    const ticket=encoded(start.ticket);
    if (ticket.length!==43) throw new TypeError();
    const publicKey=options(start.publicKey,create);
    const method=create ? "create" : "get";
    const pending=navigator.credentials[method]({publicKey,signal});
    // Some older browsers ignore signal. A dismissed dialog must not
    // submit their late result or keep the caller waiting.
    const stopped=signal && new Promise((_,reject)=>{
      abort=()=>reject(cancelled());
      signal.addEventListener("abort",abort,{once:true});
      if (signal.aborted) abort();
    });
    const result=await (stopped ? Promise.race([pending,stopped]) : pending);
    if (signal?.aborted || !result) throw cancelled();
    return {ticket,credential:serialize(result,create)};
  } catch (error) {
    if (signal?.aborted || ["AbortError","NotAllowedError","TimeoutError"].includes(error?.name))
      throw cancelled();
    if (create && error?.name==="InvalidStateError")
      throw new Error("На этом устройстве уже есть такой ключ доступа.");
    throw new Error(create ? "Не удалось добавить ключ доступа." : "Не удалось войти с ключом доступа.");
  } finally {
    if (abort) signal.removeEventListener("abort",abort);
  }
}

export function register(start,signal) {
  return request(start,signal,true);
}

export function authenticate(start,signal) {
  return request(start,signal,false);
}
