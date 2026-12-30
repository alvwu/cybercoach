import {mkdirSync,copyFileSync,cpSync} from "node:fs";
mkdirSync("public/ocr",{recursive:true});
cpSync("node_modules/tesseract.js-core","public/ocr/core",{recursive:true});
for(const asset of ["worker.min.js","tesseract.min.js","worker.min.js.LICENSE.txt","tesseract.min.js.LICENSE.txt"])
  copyFileSync("node_modules/tesseract.js/dist/"+asset,"public/ocr/"+asset);
copyFileSync(process.env.OCR_DATA || "/usr/share/tesseract-ocr/5/tessdata/eng.traineddata","public/ocr/eng.traineddata");
copyFileSync("node_modules/tesseract.js-core/tesseract-core-lstm.wasm","public/ocr/tesseract-core-lstm.wasm");
