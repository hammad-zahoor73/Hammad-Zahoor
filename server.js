const express=require("express");
const path=require("path");
const bcrypt=require("bcryptjs");
const Database=require("better-sqlite3");
const session=require("express-session");
const SQLiteStore=require("connect-sqlite3")(session);
const helmet=require("helmet");
const rateLimit=require("express-rate-limit");

const app=express();
const PORT=process.env.PORT||3000;
const db=new Database("app.sqlite");
db.pragma("journal_mode=WAL");

db.exec(`
CREATE TABLE IF NOT EXISTS users(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 name TEXT NOT NULL,
 email TEXT NOT NULL UNIQUE,
 password_hash TEXT NOT NULL,
 role TEXT NOT NULL DEFAULT 'user',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP
);
CREATE TABLE IF NOT EXISTS projects(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 title TEXT NOT NULL,
 description TEXT DEFAULT '',
 status TEXT NOT NULL DEFAULT 'Active',
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS tasks(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 title TEXT NOT NULL,
 done INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
CREATE TABLE IF NOT EXISTS messages(
 id INTEGER PRIMARY KEY AUTOINCREMENT,
 user_id INTEGER NOT NULL,
 title TEXT NOT NULL,
 body TEXT NOT NULL,
 read INTEGER NOT NULL DEFAULT 0,
 created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,
 FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
);
`);

app.use(helmet({contentSecurityPolicy:false}));
app.use(express.json({limit:"50kb"}));
app.use(express.urlencoded({extended:false,limit:"50kb"}));
app.use(session({
 store:new SQLiteStore({db:"sessions.sqlite",dir:"./"}),
 secret:process.env.SESSION_SECRET||"CHANGE_ME_TO_A_LONG_RANDOM_SECRET",
 name:"sid",
 resave:false,
 saveUninitialized:false,
 cookie:{httpOnly:true,sameSite:"lax",secure:process.env.NODE_ENV==="production",maxAge:7*24*60*60*1000}
}));
app.use(express.static(path.join(__dirname,"public")));

const authLimiter=rateLimit({windowMs:15*60*1000,max:50,standardHeaders:true,legacyHeaders:false});
app.use("/api/login",authLimiter);
app.use("/api/signup",authLimiter);

function user(req){return req.session.userId?db.prepare("SELECT id,name,email,role,created_at FROM users WHERE id=?").get(req.session.userId):null}
function requireAuth(req,res,next){const u=user(req);if(!u)return res.status(401).json({error:"Please log in first."});req.user=u;next()}
function clean(v,max=200){return String(v??"").trim().slice(0,max)}

app.post("/api/signup",async(req,res)=>{
 const name=clean(req.body.name,80),email=clean(req.body.email,160).toLowerCase(),password=String(req.body.password||"");
 if(name.length<2||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||password.length<8)
   return res.status(400).json({error:"Enter a valid name, email and password of at least 8 characters."});
 if(db.prepare("SELECT id FROM users WHERE email=?").get(email))
   return res.status(409).json({error:"An account with this email already exists."});
 const hash=await bcrypt.hash(password,12);
 const info=db.prepare("INSERT INTO users(name,email,password_hash) VALUES(?,?,?)").run(name,email,hash);
 db.prepare("INSERT INTO messages(user_id,title,body) VALUES(?,?,?)").run(info.lastInsertRowid,"Welcome to Hammad Zahoor","Your Hammad Zahoor account has been created successfully.");
 req.session.userId=info.lastInsertRowid;
 res.json({ok:true});
});

app.post("/api/login",async(req,res)=>{
 const email=clean(req.body.email,160).toLowerCase(),password=String(req.body.password||"");
 const row=db.prepare("SELECT * FROM users WHERE email=?").get(email);
 if(!row||!(await bcrypt.compare(password,row.password_hash)))return res.status(401).json({error:"Incorrect email or password."});
 req.session.regenerate(err=>{
   if(err)return res.status(500).json({error:"Could not start secure session."});
   req.session.userId=row.id;res.json({ok:true});
 });
});

app.post("/api/logout",requireAuth,(req,res)=>req.session.destroy(()=>res.json({ok:true})));

app.get("/api/me",requireAuth,(req,res)=>res.json({user:req.user}));

app.put("/api/profile",requireAuth,(req,res)=>{
 const name=clean(req.body.name,80),email=clean(req.body.email,160).toLowerCase();
 if(name.length<2||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return res.status(400).json({error:"Enter a valid name and email."});
 try{db.prepare("UPDATE users SET name=?,email=? WHERE id=?").run(name,email,req.user.id);res.json({ok:true})}
 catch(e){res.status(409).json({error:"That email is already in use."})}
});

app.put("/api/password",requireAuth,async(req,res)=>{
 const current=String(req.body.current||""),next=String(req.body.next||"");
 const row=db.prepare("SELECT password_hash FROM users WHERE id=?").get(req.user.id);
 if(!(await bcrypt.compare(current,row.password_hash)))return res.status(400).json({error:"Current password is incorrect."});
 if(next.length<8)return res.status(400).json({error:"New password must be at least 8 characters."});
 db.prepare("UPDATE users SET password_hash=? WHERE id=?").run(await bcrypt.hash(next,12),req.user.id);
 res.json({ok:true});
});

app.get("/api/projects",requireAuth,(req,res)=>res.json({items:db.prepare("SELECT * FROM projects WHERE user_id=? ORDER BY id DESC").all(req.user.id)}));
app.post("/api/projects",requireAuth,(req,res)=>{
 const title=clean(req.body.title,100),description=clean(req.body.description,500);
 if(!title)return res.status(400).json({error:"Project title is required."});
 const r=db.prepare("INSERT INTO projects(user_id,title,description) VALUES(?,?,?)").run(req.user.id,title,description);
 res.json({id:r.lastInsertRowid});
});
app.delete("/api/projects/:id",requireAuth,(req,res)=>{db.prepare("DELETE FROM projects WHERE id=? AND user_id=?").run(req.params.id,req.user.id);res.json({ok:true})});

app.get("/api/tasks",requireAuth,(req,res)=>res.json({items:db.prepare("SELECT * FROM tasks WHERE user_id=? ORDER BY done,id DESC").all(req.user.id)}));
app.post("/api/tasks",requireAuth,(req,res)=>{
 const title=clean(req.body.title,160);if(!title)return res.status(400).json({error:"Task title is required."});
 const r=db.prepare("INSERT INTO tasks(user_id,title) VALUES(?,?)").run(req.user.id,title);res.json({id:r.lastInsertRowid});
});
app.patch("/api/tasks/:id",requireAuth,(req,res)=>{db.prepare("UPDATE tasks SET done=? WHERE id=? AND user_id=?").run(req.body.done?1:0,req.params.id,req.user.id);res.json({ok:true})});
app.delete("/api/tasks/:id",requireAuth,(req,res)=>{db.prepare("DELETE FROM tasks WHERE id=? AND user_id=?").run(req.params.id,req.user.id);res.json({ok:true})});

app.get("/api/messages",requireAuth,(req,res)=>res.json({items:db.prepare("SELECT * FROM messages WHERE user_id=? ORDER BY id DESC").all(req.user.id)}));
app.patch("/api/messages/:id/read",requireAuth,(req,res)=>{db.prepare("UPDATE messages SET read=1 WHERE id=? AND user_id=?").run(req.params.id,req.user.id);res.json({ok:true})});

app.get("/api/stats",requireAuth,(req,res)=>{
 const p=db.prepare("SELECT COUNT(*) n FROM projects WHERE user_id=?").get(req.user.id).n;
 const t=db.prepare("SELECT COUNT(*) n FROM tasks WHERE user_id=?").get(req.user.id).n;
 const done=db.prepare("SELECT COUNT(*) n FROM tasks WHERE user_id=? AND done=1").get(req.user.id).n;
 const unread=db.prepare("SELECT COUNT(*) n FROM messages WHERE user_id=? AND read=0").get(req.user.id).n;
 res.json({projects:p,tasks:t,completion:t?Math.round(done/t*100):0,unread});
});

app.get("*",(req,res)=>res.sendFile(path.join(__dirname,"public","index.html")));
app.listen(PORT,()=>console.log(`Running on http://localhost:${PORT}`));
