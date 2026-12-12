import {removeBackground} from './bgr.mjs';
onmessage=async e=>{try{const t=performance.now();const b=await removeBackground(e.data.blob,{publicPath:e.data.base,model:'isnet_quint8',output:{format:'image/png'},progress:(k,c,n)=>postMessage({p:[k,c,n]})});postMessage({b,ms:performance.now()-t})}catch(err){postMessage({err:String(err&&err.stack||err)})}};
