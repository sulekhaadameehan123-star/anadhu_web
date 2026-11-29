const express=require('express'),http=require('http'),{Pool}=require('pg'),bcrypt=require('bcryptjs'),jwt=require('jsonwebtoken'),
cookieParser=require('cookie-parser'),cookie=require('cookie'),helmet=require('helmet'),{Server}=require('socket.io');
const prod=process.env.NODE_ENV==='production',SECRET=process.env.JWT_SECRET||(prod?null:'dev-secret');
if(!SECRET)throw new Error('Set JWT_SECRET');
const db=process.env.DATABASE_URL,
pool=new Pool({connectionString:db,ssl:db&&!/localhost|127\.0\.0\.1/.test(db)?{rejectUnauthorized:false}:false});
const app=express(),srv=http.createServer(app),io=new Server(srv);
app.set('trust proxy',1);
app.use(helmet({contentSecurityPolicy:{directives:{defaultSrc:["'self'"],scriptSrc:["'self'"],styleSrc:["'self'","https://fonts.googleapis.com"],
fontSrc:["https://fonts.gstatic.com"],connectSrc:["'self'","ws:","wss:"],imgSrc:["'self'","data:"],upgradeInsecureRequests:null}}}));
app.use(express.json({limit:'50kb'}),cookieParser());

const h=f=>(q,s)=>f(q,s).catch(e=>{console.error(e);s.status(500).json({error:'Something went wrong. Please try again.'})});
const hits=new Map();
const limit=(q,s,n)=>{const k=q.ip,c=(hits.get(k)||0)+1;hits.set(k,c);setTimeout(()=>hits.set(k,Math.max(0,(hits.get(k)||1)-1)),9e5).unref();
 c>10?s.status(429).json({error:'Too many attempts. Try again in 15 minutes.'}):n()};
const setC=(s,u)=>s.cookie('t',jwt.sign({id:u.id,role:u.role,name:u.name},SECRET,{expiresIn:'7d'}),{httpOnly:true,sameSite:'lax',secure:prod,maxAge:6048e5});
const auth=(q,s,n)=>{try{q.u=jwt.verify(q.cookies.t,SECRET);n()}catch(e){s.status(401).json({error:'Please log in'})}};
const admin=(q,s,n)=>q.u.role==='admin'?n():s.status(403).json({error:'Admins only'});
const pub=u=>({id:u.id,name:u.name,role:u.role}),emailOk=e=>/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(e);

app.get('/healthz',(q,s)=>s.send('ok'));
app.post('/api/register',limit,h(async(q,s)=>{
 const name=String(q.body.name||'').trim().slice(0,80),email=String(q.body.email||'').trim().toLowerCase(),pw=String(q.body.password||'');
 if(!name||!emailOk(email)||pw.length<8)return s.status(400).json({error:'Enter your name, a valid email and a password of at least 8 characters.'});
 const role=process.env.ADMIN_EMAIL&&process.env.ADMIN_EMAIL.toLowerCase()===email?'admin':'client';
 try{const r=await pool.query('insert into users(email,name,hash,role) values($1,$2,$3,$4) returning *',[email,name,await bcrypt.hash(pw,10),role]);
  setC(s,r.rows[0]);s.json(pub(r.rows[0]))}
 catch(e){if(e.code==='23505')return s.status(409).json({error:'This email is already registered. Log in instead.'});throw e}}));
app.post('/api/login',limit,h(async(q,s)=>{
 const r=await pool.query('select * from users where email=$1',[String(q.body.email||'').trim().toLowerCase()]),u=r.rows[0];
 if(!u||!(await bcrypt.compare(String(q.body.password||''),u.hash)))return s.status(401).json({error:'Wrong email or password.'});
 setC(s,u);s.json(pub(u))}));
app.post('/api/logout',(q,s)=>{s.clearCookie('t');s.json({ok:true})});
app.get('/api/me',auth,(q,s)=>s.json(pub(q.u)));

const ST=['brief_submitted','files_received','in_progress','quality_check','ready_for_review','delivered'];
app.post('/api/orders',auth,h(async(q,s)=>{
 const b=q.body,kind=['video','animation','design'].includes(b.kind)?b.kind:'video',
 details={description:String(b.description||'').slice(0,2000).trim(),format:String(b.format||'').slice(0,200)},link=String(b.link||'').trim().slice(0,500);
 if(!details.description)return s.status(400).json({error:'Describe what you need.'});
 if(link&&!/^https:\/\//.test(link))return s.status(400).json({error:'File link must start with https://'});
 const r=await pool.query('insert into orders(user_id,kind,details,link,rush) values($1,$2,$3,$4,$5) returning *',[q.u.id,kind,details,link||null,!!b.rush]);
 s.json(r.rows[0])}));
app.get('/api/orders',auth,h(async(q,s)=>{const a=q.u.role==='admin';
 const r=await pool.query(`select o.*,u.name client from orders o join users u on u.id=o.user_id ${a?'':'where o.user_id=$1'} order by o.created_at desc limit 200`,a?[]:[q.u.id]);
 s.json(r.rows)}));
app.patch('/api/orders/:id',auth,admin,h(async(q,s)=>{
 if(!ST.includes(q.body.status))return s.status(400).json({error:'Unknown status'});
 await pool.query('update orders set status=$1 where id=$2',[q.body.status,+q.params.id]);s.json({ok:true})}));
app.get('/api/messages/:t',auth,h(async(q,s)=>{const t=q.u.role==='admin'?+q.params.t:q.u.id;
 const r=await pool.query('select m.*,u.name from messages m join users u on u.id=m.sender where thread=$1 order by m.id desc limit 100',[t]);
 s.json(r.rows.reverse())}));
app.get('/api/threads',auth,admin,h(async(q,s)=>{
 const r=await pool.query('select u.id,u.name,max(m.created_at) last from messages m join users u on u.id=m.thread group by u.id,u.name order by last desc');
 s.json(r.rows)}));

io.use((so,n)=>{try{so.u=jwt.verify(cookie.parse(so.handshake.headers.cookie||'').t,SECRET);n()}catch(e){n(new Error('auth'))}});
io.on('connection',so=>{so.join(so.u.role==='admin'?'admins':'t:'+so.u.id);
 so.on('msg',async d=>{try{const body=String(d&&d.body||'').trim().slice(0,2000),t=so.u.role==='admin'?+d.thread:so.u.id;if(!body||!t)return;
  await pool.query('insert into messages(thread,sender,body) values($1,$2,$3)',[t,so.u.id,body]);
  io.to('t:'+t).to('admins').emit('msg',{thread:t,sender:so.u.id,name:so.u.name,body,created_at:new Date()})}catch(e){console.error(e)}})});

app.use(express.static('public'));
const SQL=`
create table if not exists users(id serial primary key,email text unique not null,name text not null,hash text not null,role text not null default 'client',created_at timestamptz default now());
create table if not exists orders(id serial primary key,user_id int not null references users(id),kind text not null,details jsonb not null,link text,rush boolean default false,status text not null default 'brief_submitted',created_at timestamptz default now());
create table if not exists messages(id serial primary key,thread int not null references users(id),sender int not null references users(id),body text not null,created_at timestamptz default now());
create index if not exists orders_user_idx on orders(user_id);create index if not exists msg_thread_idx on messages(thread,id);`;
pool.query(SQL).then(()=>srv.listen(process.env.PORT||3000,()=>console.log('Akisora running'))).catch(e=>{console.error(e);process.exit(1)});
