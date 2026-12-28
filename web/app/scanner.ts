type Mode = "message"|"url"|"screenshot";
type Level = "few"|"caution"|"high";
type Result = {level:Level,preview:{message:string,signals:string[]},votes:string[],models:string[]};
type WorkerOCR = {recognize:(file:File)=>Promise<{data:{text:string}}>, terminate:()=>Promise<void>};
type OCR = {createWorker:(lang:string,mode:number,opts:object)=>Promise<WorkerOCR>};

async function readImage(file:File) {
  if(!["image/jpeg","image/png"].includes(file.type)||file.size>5*1024*1024) throw Error();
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
  let history:Level[]=[];
  let result:Result|undefined;
  const t=(a:string,b:string)=>es?b:a;
  const put=(id:string,value:string)=>{get(id).textContent=value};
  const level=(v:Level)=>({
    few:t("Few warning signs","Pocas señales de alerta"),
    caution:t("Pause and verify","Verifica antes de actuar"),
    high:t("High risk of a scam","Alto riesgo de estafa")
  })[v];
  const evidence:Record<string,string[]>={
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
    put("hint",t("English PNG or JPEG up to 5 MB. Your browser reads the image here. Edit the text before checking.","PNG o JPEG en inglés de hasta 5 MB. El navegador lee la imagen aquí. Edita el texto antes de enviarlo."));
    put("lang",t("Español","English"));
    put("contrast",t("Contrast","Contraste"));
    put("tag",t("SCAM CHECKER","DETECTOR DE ESTAFAS"));
    put("heading",t("Does this look suspicious?","¿Parece sospechoso?"));
    put("subtitle",t("Take a moment to check before you reply, click or pay.","Revisa antes de responder, hacer clic o pagar."));
    put("sample",t("Try an example","Ver ejemplo"));
    put("clear",t("Clear","Borrar"));
    put("privacy",t("Only the text above and check type go to CyberCoach. Remove private details first. AI is off for this check.","Solo se envían el texto y el tipo de revisión a CyberCoach. Quita datos privados. Sin IA en esta revisión."));
    put("about",t("How does this work?","¿Cómo funciona?"));
    put("info",t("CyberCoach checks English wording and link patterns on its server without opening links. It can miss scams or flag genuine messages. Recent results disappear on refresh.","El servidor analiza texto en inglés y patrones de enlaces sin abrirlos. Puede equivocarse. Al recargar se borra el historial."));
    put("recent",t("Recent checks","Revisiones recientes"));
    put("erase",t("Clear history","Borrar historial"));
    list("history",history.map(level));
    if(!result)return;
    const {preview,models,votes}=result;
    get("result").hidden=false;
    put("rules",t("PATTERN CHECK","PATRONES"));
    put("risk",level(result.level));
    list("signals",preview.signals.map(s=>evidence[s]?.[Number(es)]||t("Unusual link","Enlace inusual")));
    put("note",t("This check can miss scams or flag genuine messages. It cannot confirm who sent this.","Puede haber errores. No se verifica la identidad del remitente."));
    put("next",t("What to do next","Qué hacer ahora"));
    put("action",t("Avoid links in the message. Open the official app or call a number you already trust. Never share a login code.","Evita abrir enlaces. Usa la aplicación oficial o llama a un número de confianza. Nunca compartas códigos de acceso."));
    get("remote").hidden=!models.length||!!votes.length;
    put("summary",t("Optional AI review","Revisión opcional con IA"));
    put("warning",t("Checking again sends your text to CyberCoach and this preview to the providers below. Masking can miss details. Review carefully.","Se reenviará el texto a CyberCoach y esta vista a los proveedores. Revisa posibles datos privados.")+" "+models.join(", "));
    put("preview",JSON.stringify(preview,null,2));
    put("ai",t("Send preview","Enviar vista previa"));
    put("votes",votes.length?t("AI estimates • ","Estimaciones IA • ")+votes.map((v,i)=>models[i]+" — "+v).join(", "):"");
    put("report",t("Save report","Guardar informe"));
  }
  function reset(clear=true){
    version++;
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
        body:JSON.stringify({kind:mode,text:input.value,ai}),signal:AbortSignal.timeout?.(35000)});
      if(!response.ok)throw Error();
      const data:Result=await response.json();
      if(version!==current)return;
      result=data;
      if(!ai)history=[data.level,...history].slice(0,10);
      put("status","");render();get("risk").focus();
    }catch{
      if(version===current)put("status",t("Couldn’t check. Check the input (links need http:// or https://) or try later.","No se pudo revisar. Verifica el texto o el enlace e inténtalo más tarde."));
    }finally{if(version===current)busy(false)}
  }
  modes.forEach(m=>get(m).onclick=()=>{if(mode!==m){mode=m;reset();render()}});
  input.oninput=()=>reset(false);
  get("sample").onclick=()=>{
    input.value=mode==="url"?"https://192.0.2.1":"Urgent! Act now to verify your account. Enter your password at https://192.0.2.1";
    reset(false);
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
    a.href=URL.createObjectURL(new Blob([["rules","risk","signals","note","action","votes"].map(id=>get(id).innerText).join("\n")],{type:"text/plain"}));
    a.click();setTimeout(()=>URL.revokeObjectURL(a.href),1000);
  };
  render();
  return ()=>{version++};
}
