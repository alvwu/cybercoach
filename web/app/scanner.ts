type Mode = "message"|"url"|"screenshot";
type Level = "few"|"caution"|"high";
type Result = {level:Level,preview:{context:string[],signals:string[]},votes:string[],models:string[]};
type WorkerOCR = {recognize:(file:File)=>Promise<{data:{text:string}}>, terminate:()=>Promise<void>};
type OCR = {createWorker:(lang:string,mode:number,opts:object)=>Promise<WorkerOCR>};

async function readImage(file:File) {
  if(!["image/jpeg","image/png"].includes(file.type)||file.size>5*1024*1024) throw Error();
  const header=new Uint8Array(await file.slice(0,24).arrayBuffer());
  const png=file.type==="image/png";
  const signature=png?[137,80,78,71,13,10,26,10]:[255,216,255];
  if(header.length<24 || signature.some((byte,i)=>header[i]!==byte)) throw Error();
  const view=new DataView(header.buffer);
  if(png && view.getUint32(16)*view.getUint32(20)>12000000) throw Error();
  const bitmap=await createImageBitmap(file);
  const pixels=bitmap.width*bitmap.height;
  bitmap.close();
  if(pixels>12000000) throw Error();
  const global=window as Window & {Tesseract?:OCR};
  if(!global.Tesseract) await new Promise<void>((resolve,reject)=>{
    const script=document.createElement("script");
    script.src="/ocr/tesseract.min.js";
    script.onload=()=>resolve();
    script.onerror=reject;
    document.head.append(script);
  });
  const base=location.origin+"/ocr/";
  const worker=await global.Tesseract!.createWorker("eng",1,{
    workerPath:base+"worker.min.js",workerBlobURL:false,
    corePath:base+"core/tesseract-core-lstm.js",langPath:base.slice(0,-1),gzip:false
  });
  try {return (await worker.recognize(file)).data.text.trim()}
  finally {await worker.terminate()}
}

export function connect(){
  const get=(id:string)=>document.getElementById(id)!;
  const input=get("input") as HTMLTextAreaElement;
  const image=get("image") as HTMLInputElement;
  const modes:Mode[]=["message","url","screenshot"];
  let mode:Mode="message", es=false, version=0;
  let demo=false;
  const done=new Set<number>();
  let history:Level[]=[];
  let result:Result|undefined;
  const t=(a:string,b:string)=>es?b:a;
  const put=(id:string,value:string)=>{get(id).textContent=value};
  const level=(v:Level)=>({
    few:t("No clear warning signs","Sin coincidencia clara"),
    caution:t("Pause and verify","Verifica antes de actuar"),
    high:t("High risk of a scam","Alto riesgo de estafa")
  })[v];
  const evidence:Record<string,string[]>={
    secret_request:["Request to share a secret","Solicitud de un dato secreto"],
    gift_purchase:["Request to buy gift cards","Solicitud de tarjetas de regalo"],
    gift_transfer:["Request for gift card details","Solicitud de datos de una tarjeta"],
    money_request:["Request to send money","Solicitud de dinero"],
    advance_fee:["Payment tied to a prize","Pago por un premio"],
    collection_link:["Payment link for travel or delivery","Enlace de cobro"],
    work_deposit:["Paying to get paid","Pago para cobrar"],
    coerced_payment:["Pressure to move money","Presión para pagar"],
    remote_support:["Possible support impersonation","Posible suplantación"],
    macro_request:["Request to enable active content","Contenido activo"],
    refund_return:["Unusual refund request","Reembolso inusual"],
    investment_pitch:["Promises about returns","Ganancias prometidas"],
    social_payment:["Online contact and payment","Contacto en línea y pago"],
    pin_request:["Request for a PIN","Solicitud de PIN"],
    review_needed:["Check the context","Revisa el contexto"],
    brand_decoy:["A brand name inside another address","Marca dentro de otra dirección"],
    urgency:["Pressure to act quickly","Presión para actuar rápido"],
    credential_ask:["Mentions passwords or sensitive details","Menciona datos personales o claves"],
    domain_mismatch:["A link differs from a brand mentioned","Enlace distinto a la marca mencionada"],
    suspicious_tld:["Unusual web address ending","Terminación web poco común"],
    shortened_url:["A short link hides its destination","Enlace acortado"],
    sender_spoof:["Possible sender impersonation","Posible suplantación"],
    homoglyph:["Look-alike characters in a link","Caracteres engañosos"],
    ip_address_url:["Numeric web address","Dirección web numérica"],
    excessive_subdomains:["Many parts in a web address","Dirección web compleja"]
  };
  function list(id:string,items:string[]){
    get(id).textContent="";get(id).append(...items.map(item=>{
      const li=document.createElement("li"); li.textContent=item; return li;
    }));
  }
  function render(){
    document.documentElement.lang=es?"es":"en";
    const names=es?["Mensaje","Enlace","Captura"]:["Message","Link","Screenshot"];
    modes.forEach((m,i)=>{
      get(m).setAttribute("aria-pressed",String(m===mode));
      get(m).querySelector("span")!.textContent=names[i];
    });
    get("upload").hidden=mode!=="screenshot";
    get("sample").hidden=mode==="screenshot";
    input.placeholder=mode==="url"?"https://example.com":t("Paste a text, email or chat here…","Pega un mensaje o correo aquí…");
    put("label",mode==="url"?t("Paste a full link","Pega el enlace completo"):mode==="screenshot"?t("Review extracted text","Revisa el texto"):t("Paste your message","Pega tu mensaje"));
    put("scan",t("Check "+names[modes.indexOf(mode)].toLowerCase()+"","Revisar"));
    put("hint",t("Never choose a sensitive screenshot. English PNG or JPEG up to 5 MB. Your browser reads the image here. Edit the text before checking.","Nunca elijas capturas con datos sensibles. PNG o JPEG en inglés de hasta 5 MB. El navegador lee la imagen aquí. Edita el texto antes de enviarlo."));
    put("lang",t("Español","English"));
    put("contrast",t("Contrast","Contraste"));
    put("tag",t("INVITE-ONLY BETA","BETA POR INVITACIÓN"));
    put("heading",t("Pause. Check.","Pausa. Revisa."));
    put("act",t("Act.","Actúa."));
    put("subtitle",t("This noncommercial student hackathon experiment helps you practice spotting scams. It can miss scams and can’t prove anything is safe.","Este proyecto educativo sin fines comerciales de un hackatón universitario te ayuda a reconocer estafas. Puede pasarlas por alto y no garantiza tu seguridad."));
    put("question",t("Let’s take a look.","¿Qué te preocupa?"));
    put("private",t("Fictional or anonymized examples only","Solo ejemplos ficticios o anónimos"));
    put("sample",t("Start with a sample","Probar ejemplo"));
    get("size").setAttribute("aria-label", t("Larger text","Texto grande"));
    put("clear",t("Clear","Borrar"));
    put("privacy",t("Never enter passwords, codes or sensitive screenshots. CyberCoach receives the text and check type. AI is off for this check.","Nunca uses contraseñas, códigos ni capturas sensibles. CyberCoach recibe el texto y el tipo de revisión. Sin IA en esta revisión."));
    put("about",t("How does this work?","¿Cómo funciona?"));
    put("info",t("CyberCoach checks English wording and link patterns on its server without opening links. It can miss scams or flag genuine messages. Recent results disappear on refresh.","El servidor analiza texto en inglés y patrones de enlaces sin abrirlos. Puede equivocarse. Al recargar se borra el historial."));
    put("recent",t("Recent checks","Revisiones recientes"));
    put("erase",t("Clear history","Borrar historial"));
    list("history",history.map(level));
    get("form").hidden=!!result;
    get("coach").classList.toggle("showing",!!result);
    if(!result)return;
    const {preview,models,votes}=result;
    get("result").hidden=false;
    get("result").dataset.risk=result.level;
    put("back",t("Edit input","Editar"));
    put("again",t("New check","Otra revisión"));
    put("rules",demo?t("SAMPLE • RULES","EJEMPLO • REGLAS"):t("PATTERN CHECK","PATRONES"));
    put("risk",level(result.level));
    put("note",mode==="url"?t("We didn’t open the link. This beta can miss scams and can’t prove the site is safe.","No abrimos el enlace. Esta beta puede pasar por alto estafas y no garantiza que el sitio sea seguro."):t("This beta can miss scams. The result can’t prove the message is safe or verify the sender.","Esta beta puede pasar por alto estafas. No confirma la seguridad del mensaje ni la identidad del remitente."));
    put("why",t("What stood out","Señales"));
    const why:Record<string,string>={
      secret_request:t("A code or password could let someone sign in as you.","Un código o clave permite entrar en tu cuenta."),
      gift_purchase:t("A gift card can be hard to recover once someone uses it.","Recuperar el dinero de una tarjeta usada puede ser difícil."),
      gift_transfer:t("A photo of the code can be enough to spend the balance.","Una foto del código puede bastar para gastar el saldo."),
      money_request:t("This might be someone you know. Check with them another way before paying.","Podría ser alguien conocido. Confirma por otro medio antes de pagar."),
      advance_fee:t("An offer that asks you to pay before collecting a prize is a warning sign.","Pagar antes de recibir un premio es una señal de alerta."),
      collection_link:t("A small charge can lead to a fake checkout.","Un cobro pequeño puede llevarte a una página falsa."),
      work_deposit:t("A deposit to release wages is a warning sign.","Desconfía de depósitos para liberar salarios."),
      coerced_payment:t("Threats paired with hard-to-reverse payments deserve a second check.","Verifica las amenazas y los pagos irreversibles."),
      remote_support:t("Someone with screen access could see your account details.","Compartir la pantalla puede revelar tus datos."),
      macro_request:t("An attachment could run unwanted software.","Un adjunto puede ejecutar programas."),
      refund_return:t("A supposed refund can be used to ask for real cash.","Un reembolso falso puede costarte dinero."),
      investment_pitch:t("A promise of easy profits deserves scrutiny.","Revisa las promesas de ganancias fáciles."),
      social_payment:t("Money sent to someone you haven’t met may be hard to recover.","Puede ser difícil recuperar el dinero."),
      pin_request:t("Sharing a PIN could give someone access to your money.","Tu PIN permite acceder a tus fondos."),
      review_needed:t("This could be routine. Were you expecting it?","¿Esperabas este aviso?"),
      brand_decoy:t("The familiar name isn’t at the end of the host name.","El nombre conocido no está al final del dominio."),
      urgency:t("A deadline can rush you into skipping a safety check.","La prisa puede impedir que verifiques."),
      credential_ask:t("Someone could use login details to take over an account.","Alguien podría usar tus datos para acceder a tu cuenta."),
      ip_address_url:t("An IP address makes the organization behind a link harder to recognize.","Una dirección IP dificulta reconocer a la organización."),
      shortened_url:t("You can’t see which site will open.","No sabes qué sitio se abrirá."),
      sender_spoof:t("A display name alone doesn’t prove identity.","El nombre no confirma la identidad."),
      domain_mismatch:t("The named organization may not own this site.","Quizá la organización no sea dueña del sitio."),
      suspicious_tld:t("The ending alone doesn’t establish fraud. Verify the whole address.","Verifica la dirección completa. El sufijo no prueba fraude."),
      homoglyph:t("A small spelling change can imitate a familiar site.","Una letra puede imitar otro sitio."),
      excessive_subdomains:t("Long names can hide the part that identifies the site.","Un nombre largo puede ocultar el dominio.")
    };
    const signals=preview.signals.filter(s=>!(s==="credential_ask"&&preview.signals.includes("secret_request")));
    get("signals").textContent="";
    for(const s of signals){
      const item=document.createElement("li"), title=document.createElement("b");
      title.textContent=evidence[s]?.[Number(es)]||t("Unusual pattern","Patrón inusual");
      item.append(title,why[s]||"");
      get("signals").append(item);
    }
    if(!signals.length)list("signals",[t("This check can miss scams. Verify requests for money or access another way.","Sin señales conocidas. Podría ser una estafa nueva.")]);
    put("next",t("Your next steps","Qué hacer ahora"));
    const secret=signals.includes("secret_request")||signals.includes("pin_request");
    const credentials=secret||signals.includes("credential_ask");
    const gift=signals.includes("gift_purchase")||signals.includes("gift_transfer");
    const payment=gift||signals.includes("money_request")||signals.includes("advance_fee")||
      signals.some(s=>["collection_link","work_deposit","coerced_payment","social_payment","refund_return","investment_pitch"].includes(s));
    const link=mode==="url"||signals.some(s=>s.includes("url")||s.includes("domain")||s==="homoglyph"||s==="suspicious_tld");
    const steps=result.level==="few"?[
      mode==="url"?t("If you weren’t expecting this link, ask the sender first.","Si no esperabas este enlace, consulta al remitente."):
        t("Does this fit what you expected from the sender?","¿Es lo que esperabas del remitente?"),
      t("If anything feels off, check with them another way.","Si algo te preocupa, confirma por otro medio.")
    ]:signals.includes("remote_support")||signals.includes("macro_request")?[
      t("Don’t grant access or enable anything in the attachment.","No concedas acceso ni habilites el adjunto."),
      t("Close the request. Contact support through the official app.","Cierra la solicitud. Usa el soporte oficial."),
      t("Already gave access? Use another device to contact your bank or IT team.","Si diste acceso, contacta a tu banco o soporte desde otro dispositivo.")
    ]:payment&&!credentials?[
      gift?t("Keep the card and its code to yourself.","No compartas la tarjeta ni su código."):
        t("Hold off on sending money.","Espera antes de pagar."),
      t("Call the person or organization using a number you already know.","Llama a la persona o entidad con un número conocido."),
      t("Already paid? Contact your payment provider or card issuer right away.","¿Ya pagaste? Contacta al proveedor de pago o emisor de la tarjeta.")
    ]:[
      credentials?t("Keep passwords, PINs and codes private.","No compartas claves ni códigos."):
        signals.includes("urgency")?t("Pause before replying or paying.","Espera antes de responder o pagar."):t("Check who sent it using a contact you trust.","Verifica la fuente por separado."),
      link?t("Skip the link. Open the official app yourself.","Evita el enlace. Abre la aplicación oficial."):t("Call a number you already trust.","Llama a un número de confianza."),
      secret?t("Already sent a code or password? Contact the account provider through its official app now.","¿Ya compartiste el código o clave? Contacta al proveedor por su aplicación oficial."):
      credentials?t("If you need to sign in, go straight to the official app.","Si necesitas entrar, abre la aplicación oficial."):t("Report suspicious requests through the official support channel.","Informa al canal de asistencia oficial si sospechas fraude.")
    ];
    get("action").textContent="";
    steps.forEach((step,i)=>{
      const label=document.createElement("label"), box=document.createElement("input"), caption=document.createElement("span");
      box.type="checkbox"; box.checked=done.has(i);
      box.onchange=()=>{if(box.checked)done.add(i);else done.delete(i)};
      caption.textContent=step;
      label.append(box,caption);get("action").append(label);
    });
    const expected={high:"HIGH",few:"LOW",caution:"UNCLEAR"}[result.level];
    const valid=votes.filter(v=>v!=="UNAVAILABLE");
    put("comparison",!votes.length?t("We checked for known patterns. No AI was used.","Solo reglas • Sin revisión de IA."):
      !valid.length?t("AI unavailable. Showing rules only.","IA no disponible. Solo reglas."):
      result.level==="caution"||valid.includes("UNCLEAR")?t("Inconclusive comparison. Verify independently.","Comparación no concluyente. Verifica por separado."):
      valid.every(v=>v===expected)?t("Available AI estimates match the rules. Errors are still possible.","La IA disponible coincide con las reglas. Puede haber errores."):
      t("AI and rules differ. Verify independently before acting.","La IA y las reglas difieren. Verifica antes de actuar."));
    get("remote").hidden=!models.length||!!votes.length;
    put("summary",t("Optional AI review","Revisión opcional con IA"));
    put("warning",t("Checking again sends your text to CyberCoach and only these categories to the providers below. AI sees no original wording.","Se reenviará el texto a CyberCoach y solo las categorías a los proveedores.")+" "+models.join(", "));
    put("preview",JSON.stringify(preview,null,2));
    put("ai",t("Send preview","Enviar vista previa"));
    put("votes",votes.length?t("AI estimates • ","Estimaciones IA • ")+votes.map((v,i)=>models[i]+" — "+v).join(", "):"");
    put("report",t("Save report","Guardar informe"));
  }
  function reset(clear=true){
    version++;
    done.clear();demo=false;get("form").hidden=false;get("coach").classList.remove("showing");
    result=undefined;
    get("result").hidden=true;
    (get("remote") as HTMLDetailsElement).open=false;
    put("preview","");put("status","");
    if(clear){input.value="";image.value=""}
    put("count",input.value.length+" / 4,000");
    busy(false);
  }
  function busy(value:boolean){
    for(const id of ["scan","ai"]) (get(id) as HTMLButtonElement).disabled=value;
  }
  async function scan(ai=false){
    if(!input.value.trim()||input.value.length>4000){
      put("status",t("Enter 1–4,000 characters.","Ingresa de 1 a 4000 caracteres."));return
    }
    const current=++version;
    busy(true);put("status",t("Checking…","Revisando…"));
    try{
      const response=await fetch("/api/check",{method:"POST",headers:{"Content-Type":"application/json"},
        body:JSON.stringify({kind:mode,text:input.value,ai,consent:ai?{preview:result?.preview,models:result?.models}:null}),signal:AbortSignal.timeout?.(35000)});
      if(!response.ok)throw Error();
      const data:Result=await response.json();
      if(version!==current)return;
      result=data;
      if(!ai)history=[data.level,...history].slice(0,10);
      put("status","");render();get("risk").focus();window.scrollTo(0,0);
    }catch{
      if(version===current)put("status",ai?t("AI review unavailable. Check again before retrying.","IA no disponible. Revisa de nuevo."):t("Couldn’t check. Check the input (links need http:// or https://) or try later.","No se pudo revisar. Verifica el texto o el enlace e inténtalo más tarde."));
    }finally{if(version===current)busy(false)}
  }
  modes.forEach(m=>get(m).onclick=()=>{if(mode!==m){mode=m;reset();render()}});
  input.oninput=()=>reset(false);
  get("sample").onclick=()=>{
    input.value=mode==="url"?"https://192.0.2.1":"Urgent! Act now to verify your account. Enter your password at https://192.0.2.1";
    reset(false);demo=true;input.focus();
  };
  image.onchange=async()=>{
    const file=image.files?.[0];reset();if(!file)return;
    const current=version;
    busy(true);put("status",t("Reading on this device…","Leyendo en este dispositivo…"));
    try{
      const value=await readImage(file);
      if(!value)throw Error();
      if(version===current){input.value=value;reset(false);input.focus()}
    }catch{
      if(version===current){busy(false);put("status",t("Couldn’t read image. Paste text instead.","No se pudo leer. Pega el texto."))}
    }
  };
  get("back").onclick=()=>{reset(false);input.focus()};
  get("again").onclick=()=>{reset();input.focus()};
  get("scan").onclick=()=>scan();
  get("ai").onclick=()=>scan(true);
  get("clear").onclick=()=>reset();
  get("erase").onclick=()=>{history=[];render()};
  get("lang").onclick=()=>{es=!es;render()};
  for(const [id,name] of [["size","large"],["contrast","hc"]]){
    get(id).onclick=()=>get(id).setAttribute("aria-pressed",String(document.documentElement.classList.toggle(name)));
  }
  get("report").onclick=()=>{
    const a=document.createElement("a");
    a.download="CyberCoach.txt";
    a.href=URL.createObjectURL(new Blob([["rules","risk","signals","note","action","comparison","votes"].map(id=>get(id).innerText).join("\n")],{type:"text/plain"}));
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
  render();
  return ()=>{version++};
}
