const express = require('express');
const session = require('express-session');
const PgSession = require('connect-pg-simple')(session);
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const rateLimit = require('express-rate-limit');
const path = require('path');

const app = express();
app.set('trust proxy', 1);
app.use(express.json({ limit: '200kb' }));
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: false, max: 5 });

async function initDb() {
  await pool.query(`
    CREATE TABLE IF NOT EXISTS users (
      id BIGSERIAL PRIMARY KEY, username VARCHAR(24) UNIQUE NOT NULL,
      password_hash TEXT NOT NULL, bio TEXT NOT NULL DEFAULT '',
      role VARCHAR(10) NOT NULL DEFAULT 'user', created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS posts (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      title VARCHAR(100) NOT NULL, body TEXT NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS messages (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT REFERENCES users(id) ON DELETE SET NULL,
      body VARCHAR(2000) NOT NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS friendships (
      id BIGSERIAL PRIMARY KEY, user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      friend_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), UNIQUE(user_id, friend_id), CHECK(user_id <> friend_id)
    );
    CREATE TABLE IF NOT EXISTS groups_data (
      id BIGSERIAL PRIMARY KEY, name VARCHAR(60) NOT NULL, description VARCHAR(300) NOT NULL DEFAULT '',
      created_by BIGINT REFERENCES users(id) ON DELETE SET NULL, created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
    CREATE TABLE IF NOT EXISTS group_members (
      group_id BIGINT REFERENCES groups_data(id) ON DELETE CASCADE,
      user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(), PRIMARY KEY(group_id,user_id)
    );
    CREATE TABLE IF NOT EXISTS events (
      id BIGSERIAL PRIMARY KEY, title VARCHAR(100) NOT NULL, event_date DATE NOT NULL,
      description VARCHAR(300) NOT NULL DEFAULT '', created_by BIGINT REFERENCES users(id) ON DELETE SET NULL,
      created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
    );
  `);
  await pool.query(`INSERT INTO groups_data(name,description) SELECT '科学雑談','科学について気軽に話すグループ' WHERE NOT EXISTS (SELECT 1 FROM groups_data)`);
}
const authLimit = rateLimit({ windowMs: 15 * 60 * 1000, limit: 20, standardHeaders: true, legacyHeaders: false });
app.use(session({
  store: new PgSession({ pool, tableName: 'user_sessions', createTableIfMissing: true }),
  secret: process.env.SESSION_SECRET,
  resave: false, saveUninitialized: false,
  cookie: { httpOnly: true, sameSite: 'lax', secure: 'auto', maxAge: 7 * 24 * 60 * 60 * 1000 }
}));
const safeUser = u => ({ id: u.id, username: u.username, bio: u.bio, role: u.role });
const requireAuth = (req,res,next) => req.session.user ? next() : res.status(401).json({error:'ログインしてください'});
const requireAdmin = (req,res,next) => req.session.user?.role === 'admin' ? next() : res.status(403).json({error:'管理者権限が必要です'});
app.get('/api/health', async (req,res) => { try { await pool.query('SELECT 1'); res.json({ok:true}); } catch(e) { res.status(503).json({ok:false}); } });
app.post('/api/auth/register', authLimit, async (req,res) => {
  try {
    const username = String(req.body.username || '').trim();
    const password = String(req.body.password || '');
    if (!/^[\p{L}\p{N}_-]{3,24}$/u.test(username)) return res.status(400).json({error:'ユーザー名は3〜24文字で、英数字・日本語・_・-が使えます'});
    if (password.length < 10 || password.length > 200) return res.status(400).json({error:'パスワードは10文字以上にしてください'});
    const count = await pool.query('SELECT COUNT(*)::int AS n FROM users');
    const role = count.rows[0].n === 0 ? 'admin' : 'user';
    const hash = await bcrypt.hash(password, 12);
    const result = await pool.query('INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3) RETURNING id,username,bio,role', [username,hash,role]);
    req.session.user = safeUser(result.rows[0]); res.status(201).json({user:req.session.user,firstAdmin:role==='admin'});
  } catch(e) { if(e.code==='23505') return res.status(409).json({error:'そのユーザー名は既に使われています'}); console.error(e); res.status(500).json({error:'登録に失敗しました'}); }
});
app.post('/api/auth/login', authLimit, async (req,res) => {
  const username = String(req.body.username || '').trim(), password = String(req.body.password || '');
  const r = await pool.query('SELECT * FROM users WHERE username=$1',[username]);
  if (!r.rowCount || !(await bcrypt.compare(password,r.rows[0].password_hash))) return res.status(401).json({error:'ユーザー名またはパスワードが違います'});
  req.session.regenerate(err => { if(err) return res.status(500).json({error:'ログインに失敗しました'}); req.session.user=safeUser(r.rows[0]); res.json({user:req.session.user}); });
});
app.post('/api/auth/logout', (req,res)=>req.session.destroy(()=>{res.clearCookie('connect.sid');res.json({ok:true});}));
app.get('/api/me', (req,res)=>res.json({user:req.session.user||null}));
app.get('/api/data', async (req,res) => {
  const [posts,messages,groups,events] = await Promise.all([
    pool.query('SELECT p.id,p.title,p.body,p.created_at,u.username AS author FROM posts p LEFT JOIN users u ON u.id=p.user_id ORDER BY p.created_at DESC LIMIT 100'),
    pool.query('SELECT m.id,m.body,m.created_at,u.username AS author FROM messages m LEFT JOIN users u ON u.id=m.user_id ORDER BY m.created_at DESC LIMIT 100'),
    pool.query('SELECT g.id,g.name,g.description,COUNT(gm.user_id)::int AS members FROM groups_data g LEFT JOIN group_members gm ON gm.group_id=g.id GROUP BY g.id ORDER BY g.created_at DESC'),
    pool.query('SELECT e.id,e.title,e.event_date,e.description,u.username AS author FROM events e LEFT JOIN users u ON u.id=e.created_by ORDER BY e.event_date ASC LIMIT 100')
  ]);
  let friends=[]; if(req.session.user){const f=await pool.query('SELECT u.id,u.username FROM friendships x JOIN users u ON u.id=x.friend_id WHERE x.user_id=$1 ORDER BY u.username',[req.session.user.id]);friends=f.rows;}
  res.json({posts:posts.rows,messages:messages.rows,groups:groups.rows,events:events.rows,friends});
});
app.post('/api/posts', requireAuth, async(req,res)=>{const title=String(req.body.title||'').trim(),body=String(req.body.body||'').trim();if(!title||title.length>100||!body||body.length>5000)return res.status(400).json({error:'タイトル（100文字以内）と本文（5000文字以内）を入力してください'});const r=await pool.query('INSERT INTO posts(user_id,title,body) VALUES($1,$2,$3) RETURNING id',[req.session.user.id,title,body]);res.status(201).json({id:r.rows[0].id});});
app.delete('/api/posts/:id', requireAuth, async(req,res)=>{const r=await pool.query('DELETE FROM posts WHERE id=$1 AND (user_id=$2 OR $3)',[req.params.id,req.session.user.id,req.session.user.role==='admin']);if(!r.rowCount)return res.status(404).json({error:'投稿が見つかりません'});res.json({ok:true});});
app.post('/api/messages',requireAuth,async(req,res)=>{const body=String(req.body.body||'').trim();if(!body||body.length>2000)return res.status(400).json({error:'メッセージを入力してください（2000文字以内）'});await pool.query('INSERT INTO messages(user_id,body) VALUES($1,$2)',[req.session.user.id,body]);res.status(201).json({ok:true});});
app.post('/api/friends',requireAuth,async(req,res)=>{const name=String(req.body.username||'').trim();const f=await pool.query('SELECT id FROM users WHERE username=$1',[name]);if(!f.rowCount)return res.status(404).json({error:'ユーザーが見つかりません'});if(String(f.rows[0].id)===String(req.session.user.id))return res.status(400).json({error:'自分は追加できません'});try{await pool.query('INSERT INTO friendships(user_id,friend_id) VALUES($1,$2)',[req.session.user.id,f.rows[0].id]);}catch(e){if(e.code==='23505')return res.status(409).json({error:'追加済みです'});throw e;}res.status(201).json({ok:true});});
app.delete('/api/friends/:id',requireAuth,async(req,res)=>{await pool.query('DELETE FROM friendships WHERE user_id=$1 AND friend_id=$2',[req.session.user.id,req.params.id]);res.json({ok:true});});
app.post('/api/groups',requireAuth,async(req,res)=>{const name=String(req.body.name||'').trim(),description=String(req.body.description||'').trim();if(!name||name.length>60)return res.status(400).json({error:'グループ名を入力してください'});const c=await pool.connect();try{await c.query('BEGIN');const g=await c.query('INSERT INTO groups_data(name,description,created_by) VALUES($1,$2,$3) RETURNING id',[name,description,req.session.user.id]);await c.query('INSERT INTO group_members(group_id,user_id) VALUES($1,$2)',[g.rows[0].id,req.session.user.id]);await c.query('COMMIT');res.status(201).json({id:g.rows[0].id});}catch(e){await c.query('ROLLBACK');throw e;}finally{c.release();}});
app.post('/api/groups/:id/join',requireAuth,async(req,res)=>{await pool.query('INSERT INTO group_members(group_id,user_id) VALUES($1,$2) ON CONFLICT DO NOTHING',[req.params.id,req.session.user.id]);res.json({ok:true});});
app.post('/api/events',requireAuth,async(req,res)=>{const title=String(req.body.title||'').trim(),date=String(req.body.date||'');if(!title||title.length>100||!/^[0-9]{4}-[0-9]{2}-[0-9]{2}$/.test(date))return res.status(400).json({error:'予定名と日付を入力してください'});await pool.query('INSERT INTO events(title,event_date,description,created_by) VALUES($1,$2,$3,$4)',[title,date,String(req.body.description||'').slice(0,300),req.session.user.id]);res.status(201).json({ok:true});});
app.delete('/api/events/:id',requireAuth,async(req,res)=>{const r=await pool.query('DELETE FROM events WHERE id=$1 AND (created_by=$2 OR $3)',[req.params.id,req.session.user.id,req.session.user.role==='admin']);if(!r.rowCount)return res.status(404).json({error:'予定が見つかりません'});res.json({ok:true});});
app.patch('/api/profile',requireAuth,async(req,res)=>{const bio=String(req.body.bio||'').slice(0,1000);const r=await pool.query('UPDATE users SET bio=$1 WHERE id=$2 RETURNING id,username,bio,role',[bio,req.session.user.id]);req.session.user=safeUser(r.rows[0]);res.json({user:req.session.user});});
app.get('/api/admin/users',requireAuth,requireAdmin,async(req,res)=>{const r=await pool.query('SELECT id,username,role,created_at FROM users ORDER BY created_at');res.json(r.rows);});
app.delete('/api/admin/users/:id',requireAuth,requireAdmin,async(req,res)=>{if(String(req.params.id)===String(req.session.user.id))return res.status(400).json({error:'自分自身は削除できません'});await pool.query('DELETE FROM users WHERE id=$1',[req.params.id]);res.json({ok:true});});
app.use(express.static(path.join(__dirname,'public')));
app.get(/.*/,(req,res)=>res.sendFile(path.join(__dirname,'public','index.html')));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:'サーバーエラーが発生しました'});});
const port=process.env.PORT||10000;
initDb().then(()=>app.listen(port,'0.0.0.0',()=>console.log('Science Club Community listening on '+port))).catch(e=>{console.error('Database initialization failed',e);process.exit(1);});
