import {open} from 'node:fs/promises';
import {auditFraudRecords} from '../fraud-sentinel.mjs';

const MAX_BYTES=10*1024*1024;
let file;
try {
  if (process.argv.length !== 3) throw new Error('Usage: npm run fraud:audit -- local-export.json');
  file=await open(process.argv[2],'r');
  const stat=await file.stat();
  if (!stat.isFile() || stat.size > MAX_BYTES) throw new Error('Expected a regular JSON file no larger than 10 MiB');
  const buffer=Buffer.alloc(MAX_BYTES+1);
  let total=0;
  while(total<buffer.length){
    const {bytesRead}=await file.read(buffer,total,buffer.length-total,null);
    if(!bytesRead) break;
    total+=bytesRead;
  }
  if(total>MAX_BYTES) throw new Error('Input limit exceeded');
  const result=auditFraudRecords(JSON.parse(buffer.subarray(0,total).toString('utf8')));
  process.stdout.write(JSON.stringify(result,null,2)+'\n');
  process.exitCode=result.status==='REVIEW'?2:0;
} catch {
  process.stderr.write('Audit rejected: use one readable, valid JSON export (1–10000 records, up to 10 MiB).\n');
  process.exitCode=1;
} finally {
  if(file) await file.close();
}
