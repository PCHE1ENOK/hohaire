import {createServer} from 'node:http'
import {DatabaseSync} from 'node:sqlite'
import {readFileSync,mkdirSync} from 'node:fs'
import {randomBytes,timingSafeEqual,scrypt} from 'node:crypto'
import {promisify} from 'node:util'
import {resolve} from 'node:path'
import {fileURLToPath} from 'node:url'
const root=fileURLToPath(new URL('.',import.meta.url))
const dir=resolve(process.env.DATA_DIR||resolve(root,'data'))
mkdirSync(dir,{recursive:true})
const db=new DatabaseSync(resolve(dir,'academy.sqlite'))
db.exec('CREATE TABLE IF NOT EXISTS kv(k TEXT PRIMARY KEY,v TEXT);CREATE TABLE IF NOT EXISTS docs(k TEXT PRIMARY KEY,ext TEXT,name TEXT,items TEXT,body BLOB)')
const get=k=>db.prepare('SELECT v FROM kv WHERE k=?').get(k)?.v
const put=(k,v)=>db.prepare('INSERT OR REPLACE INTO kv VALUES (?,?)').run(k,v)
const port=Number(process.env.PORT||4317),host=process.env.HOST||'127.0.0.1',local=host==='127.0.0.1'
const random=()=>randomBytes(32).toString('hex')
const derive=async(p,s)=>promisify(scrypt)(p,s,64,{N:32768,r:8,p:3,maxmem:67108864})
const encode=async p=>{const salt=random();return salt+':'+(await derive(p,salt)).toString('hex')}
const env=process.env.ADMIN_PASSWORD
if(!local&&(!env||env.length<12))throw Error('Set ADMIN_PASSWORD (12+ characters) before starting on a public interface')
let pass=env?await encode(env):get('pass')
const html=readFileSync(resolve(root,'index.html'))
let revision=random(),sessions=new Map(),failures=[]
const sendError=(status,message)=>{throw Object.assign(Error(message),{status})}
const server=createServer(async(req,res)=>{
 res.setHeader('Cache-Control','no-store')
 res.setHeader('X-Content-Type-Options','nosniff')
 res.setHeader('X-Frame-Options','DENY')
 res.setHeader('Referrer-Policy','no-referrer')
 res.setHeader('X-Robots-Tag','noindex, nofollow')
 const json=value=>{res.setHeader('Content-Type','application/json; charset=utf-8');res.end(JSON.stringify(value))}
 try{
 const u=new URL(req.url,'http://localhost'),path=u.pathname
 if(local&&!['127.0.0.1:'+port,'localhost:'+port].includes(req.headers.host))sendError(403,'Недоступно')
 const sid=req.headers.cookie?.match(/(?:^|; *)academy=([a-f0-9]+)/)?.[1]
 const admin=(sessions.get(sid)||0)>Date.now()
 if(req.method==='GET'){
 if(path==='/'){res.setHeader('Content-Type','text/html; charset=utf-8');return res.end(html)}
 if(admin&&['/xlsx.js','/pdfcore.mjs','/pdfworker.mjs'].includes(path)){res.setHeader('Content-Type','text/javascript; charset=utf-8');return res.end(readFileSync(resolve(root,path.slice(1))))}
 if(path==='/state'){
 const response={admin,setup:!pass&&local,revision}
 if(u.searchParams.get('rev')!==revision){
 response.schedule=JSON.parse(get('schedule')||'null')
 response.library=Object.fromEntries(db.prepare('SELECT k,ext,name,items FROM docs').all().map(row=>[row.k,{key:row.k,name:row.name,ext:row.ext,items:JSON.parse(row.items),file:true}]))
 }
 return json(response)
 }
 if(path==='/download'){
 const doc=db.prepare('SELECT * FROM docs WHERE k=?').get(u.searchParams.get('key')||'')
 if(!doc)sendError(404,'Документ не найден')
 res.setHeader('Content-Type','application/octet-stream')
 res.setHeader('Content-Disposition',"attachment; filename*=UTF-8''"+encodeURIComponent(doc.name))
 return res.end(doc.body)
 }
 sendError(404,'Не найдено')
 }
 if(req.method!=='POST'||req.headers['x-academy']!=='1'||req.headers['content-type']!=='application/json'||req.headers.origin!==(local?'http://':'https://')+req.headers.host)sendError(403,'Запрос отклонён')
 if(!admin&&path!=='/login')sendError(401,'Войди в админку')
 const cap=path==='/upload'?55000000:path==='/schedule'?4000000:4096
 const chunks=[];let n=0
 for await(const buf of req){n+=buf.length;if(n>cap)sendError(413,'Файл слишком большой');chunks.push(buf)}
 let body;try{body=JSON.parse(Buffer.concat(chunks).toString())}catch{sendError(400,'Ошибка данных')}
 if(path==='/login'){
 failures=failures.filter(t=>Date.now()-t<60000)
 if(failures.length>=8)sendError(429,'Повтори через минуту')
 failures.push(Date.now())
 const p=body.password
 if(typeof p!=='string'||p.length>256)sendError(400,'Проверь пароль')
 if(!pass&&local&&body.setup){
 if(p.length<12)sendError(400,'Нужно не менее 12 символов')
 const encoded=await encode(p)
 if(pass)sendError(409,'Пароль уже создан')
 put('pass',encoded);pass=encoded
 }else{
 if(!pass)sendError(401,'Сначала задай пароль')
 const [salt,hash]=pass.split(':')
 if(!timingSafeEqual(await derive(p,salt),Buffer.from(hash,'hex')))sendError(401,'Неверный пароль')
 }
 failures=[]
 const token=random()
 sessions.set(token,Date.now()+8*3600000)
 res.setHeader('Set-Cookie','academy='+token+'; HttpOnly; SameSite=Strict; Path=/; Max-Age=28800'+(local?'':'; Secure'))
 return json({ok:true})
 }
 if(path==='/logout'){sessions.delete(sid);res.setHeader('Set-Cookie','academy=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0');return json({ok:true})}
 if(body.revision!==revision)sendError(409,'Сайт уже обновился. Обнови страницу и повтори загрузку.')
 if(path==='/upload'){
 const {key,items,name,ext,file}=body
 const data=Buffer.from(file,'base64')
 const signature={pdf:'25504446',docx:'504b0304',doc:'d0cf11e0'}[ext]
 if(!/^650[1-4]\|[^|<>]{1,140}\|(Экзамен|Зачёт|Диф\. зачёт)$/.test(key)||typeof name!=='string'||!name.toLowerCase().endsWith('.'+ext)||data.length>30000000||data.subarray(0,4).toString('hex')!==signature||!Array.isArray(items)||!items.every(a=>Array.isArray(a)&&a.length===2&&a.every(x=>typeof x==='string')))sendError(400,'Нужен PDF или Word до 30 МБ')
 db.prepare('INSERT OR REPLACE INTO docs VALUES(?,?,?,?,?)').run(key,ext,name,JSON.stringify(items),data)
 }else if(path==='/schedule'){
 const d=body.data
 if(!d||Object.keys(d).sort().join()!=='6501,6502,6503,6504'||!Object.values(d).every(l=>Array.isArray(l)&&l.length&&l.every(a=>Array.isArray(a)&&a.length===5&&/^2026-\d\d-\d\d$/.test(a[0])&&[0,1,2,3].includes(a[1])&&a.slice(2).every(t=>typeof t==='string'&&!/[<>]/.test(t)))))sendError(400,'Проверь формат расписания')
 put('schedule',JSON.stringify(d))
 }else sendError(404,'Не найдено')
 revision=random();json({ok:true})
 }catch(e){res.statusCode=e.status||500;json({error:e.status?e.message:'Не удалось обработать запрос'})}
})
server.listen(port,host,()=>console.log('http://'+host+':'+port))

