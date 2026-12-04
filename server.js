import "dotenv/config";
import express from "express";
import http from "http";
import cors from "cors";
import helmet from "helmet";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import jwt from "jsonwebtoken";
import { Server } from "socket.io";
import { PrismaClient } from "@prisma/client";

const prisma=new PrismaClient();
const app=express();
const server=http.createServer(app);
const allowedOrigins=(process.env.CLIENT_ORIGINS||process.env.CLIENT_ORIGIN||"http://localhost:3000").split(",").map(x=>x.trim()).filter(Boolean);
const io=new Server(server,{cors:{origin:allowedOrigins,methods:["GET","POST","PATCH"]}});
app.use(helmet({contentSecurityPolicy:false}));
app.use(cors({origin(origin,callback){if(!origin||allowedOrigins.includes(origin))return callback(null,true);return callback(new Error("Origin is not allowed by CORS"));}}));
app.use(express.json({limit:"1mb"}));
app.use(express.static("public"));
const JWT_SECRET=process.env.JWT_SECRET;
if(!JWT_SECRET || JWT_SECRET.length<32) throw new Error("JWT_SECRET must be set to a random secret of at least 32 characters");
const authLimiter=rateLimit({windowMs:15*60*1000,limit:30,standardHeaders:true,legacyHeaders:false,message:{error:"تعداد تلاش‌ها زیاد است؛ کمی بعد دوباره امتحان کنید"}});
const sign=user=>jwt.sign({sub:user.id,role:user.role},JWT_SECRET,{expiresIn:"7d"});
async function auth(req,res,next){
 try{const token=(req.headers.authorization||"").replace(/^Bearer /,"");const p=jwt.verify(token,JWT_SECRET);req.user=await prisma.user.findUnique({where:{id:p.sub},select:{id:true,role:true,username:true,firstName:true,lastName:true,phone:true,address:true}});if(!req.user)return res.status(401).json({error:"نشست معتبر نیست"});next();}
 catch{return res.status(401).json({error:"ابتدا وارد حساب شوید"});}
}
const roles=(...allowed)=>(req,res,next)=>allowed.includes(req.user.role)?next():res.status(403).json({error:"دسترسی غیرمجاز"});
const safeUser=u=>({id:u.id,username:u.username,firstName:u.firstName,lastName:u.lastName,phone:u.phone,address:u.address,role:u.role});
app.get("/api/health",(req,res)=>res.json({ok:true}));
app.post("/api/auth/register",authLimiter,async(req,res)=>{
 try{const {username,password,firstName,lastName,phone,address}=req.body;
 if(!username||!password||password.length<8||!firstName||!lastName||!phone||!address)return res.status(400).json({error:"همه فیلدها و رمز حداقل ۸ کاراکتری الزامی است"});
 const hash=await bcrypt.hash(password,12);const user=await prisma.user.create({data:{username,passwordHash:hash,firstName,lastName,phone,address,role:"CUSTOMER"}});
 res.status(201).json({token:sign(user),user:safeUser(user)});
 }catch(e){res.status(409).json({error:"نام کاربری یا شماره تماس قبلاً ثبت شده است"});}
});
app.post("/api/auth/login",authLimiter,async(req,res)=>{
 const {username,password}=req.body;const user=await prisma.user.findUnique({where:{username}});
 if(!user||!(await bcrypt.compare(password||"",user.passwordHash)))return res.status(401).json({error:"نام کاربری یا رمز عبور اشتباه است"});
 res.json({token:sign(user),user:safeUser(user)});
});
app.get("/api/me",auth,(req,res)=>res.json({user:req.user}));
app.get("/api/products",async(req,res)=>{
 const {q,category}=req.query;const products=await prisma.product.findMany({where:{active:true,...(category?{category:{name:category}}:{}),...(q?{OR:[{name:{contains:q,mode:"insensitive"}},{brand:{contains:q,mode:"insensitive"}}]}:{})},include:{category:true},orderBy:{name:"asc"}});
 res.json(products.map(p=>({...p,category:p.category?.name||"سایر"})));
});
app.post("/api/products",auth,roles("WAREHOUSE","ADMIN"),async(req,res)=>{
 const {name,brand,description,price,stock,emoji,category,pitch,yaw}=req.body;
 if(!name||!brand||!Number.isInteger(+price)||+price<0||!Number.isInteger(+stock)||+stock<0)return res.status(400).json({error:"نام، برند، قیمت و موجودی معتبر الزامی است"});
 const c=category?await prisma.category.upsert({where:{name:category},update:{},create:{name:category}}):null;
 const p=await prisma.product.create({data:{name,brand,description:description||"",price:+price,stock:+stock,emoji:emoji||"🛒",categoryId:c?.id,pitch:+pitch||0,yaw:+yaw||0}});
 io.emit("products:updated");res.status(201).json(p);
});
app.patch("/api/products/:id",auth,roles("WAREHOUSE","ADMIN"),async(req,res)=>{
 const data={};for(const k of ["name","brand","description","emoji","image","active"])if(req.body[k]!==undefined)data[k]=req.body[k];
 for(const k of ["price","stock","pitch","yaw"])if(req.body[k]!==undefined)data[k]=Number(req.body[k]);
 if(data.price!==undefined&&(!Number.isInteger(data.price)||data.price<0)||data.stock!==undefined&&(!Number.isInteger(data.stock)||data.stock<0))return res.status(400).json({error:"قیمت یا موجودی نامعتبر است"});
 if(req.body.category){const c=await prisma.category.upsert({where:{name:req.body.category},update:{},create:{name:req.body.category}});data.categoryId=c.id;}
 const p=await prisma.product.update({where:{id:req.params.id},data});io.emit("products:updated");res.json(p);
});
app.get("/api/categories",async(req,res)=>res.json(await prisma.category.findMany({orderBy:{name:"asc"}})));
app.post("/api/orders",auth,roles("CUSTOMER"),async(req,res)=>{
 const {items,notes,address}=req.body;if(!Array.isArray(items)||!items.length)return res.status(400).json({error:"سبد خرید خالی است"});
 try{
 const order=await prisma.$transaction(async tx=>{
 let total=0;const lines=[];
 for(const item of items){const p=await tx.product.findUnique({where:{id:item.productId}});const qty=Number(item.quantity);
 if(!p||!p.active||!Number.isInteger(qty)||qty<1||p.stock<qty)throw new Error(`موجودی کافی برای ${p?.name||"محصول"} وجود ندارد`);
 total+=p.price*qty;lines.push({productId:p.id,quantity:qty,unitPrice:p.price});
 }
 const created=await tx.order.create({data:{customerId:req.user.id,total,address:address||req.user.address,phone:req.user.phone,notes,items:{create:lines}},include:{items:{include:{product:true}},customer:true}});
 for(const line of lines){
  const changed=await tx.product.updateMany({where:{id:line.productId,active:true,stock:{gte:line.quantity}},data:{stock:{decrement:line.quantity}}});
  if(changed.count!==1)throw new Error("موجودی یکی از محصولات تغییر کرده است؛ سبد خرید را دوباره بررسی کنید");
 }
 return created;
 });
 io.emit("orders:new",{id:order.id,status:order.status,createdAt:order.createdAt});io.emit("products:updated");
 res.status(201).json(order);
 }catch(e){res.status(400).json({error:e.message||"ثبت سفارش انجام نشد"});}
});
app.get("/api/orders/mine",auth,roles("CUSTOMER"),async(req,res)=>res.json(await prisma.order.findMany({where:{customerId:req.user.id},include:{items:{include:{product:true}},courier:{select:{firstName:true,lastName:true,phone:true}}},orderBy:{createdAt:"desc"}})));
app.get("/api/orders",auth,roles("COURIER","WAREHOUSE","ADMIN"),async(req,res)=>{
 const where=req.user.role==="COURIER"?{OR:[{status:"NEW"},{courierId:req.user.id}]}:{};
 res.json(await prisma.order.findMany({where,include:{customer:{select:{firstName:true,lastName:true,phone:true,address:true}},items:{include:{product:true}},courier:{select:{firstName:true,lastName:true}}},orderBy:{createdAt:"desc"}}));
});
app.patch("/api/orders/:id/status",auth,roles("COURIER","WAREHOUSE","ADMIN"),async(req,res)=>{
 const allowed=["ACCEPTED","PREPARING","READY_FOR_PICKUP","PICKED_UP","DELIVERED","CANCELLED"];
 if(!allowed.includes(req.body.status))return res.status(400).json({error:"وضعیت نامعتبر است"});
 const order=await prisma.order.findUnique({where:{id:req.params.id}});
 if(!order)return res.status(404).json({error:"سفارش پیدا نشد"});
 const data={status:req.body.status};if(req.user.role==="COURIER"&&!order.courierId)data.courierId=req.user.id;
 const updated=await prisma.order.update({where:{id:order.id},data});
 io.emit("orders:updated",{id:updated.id,status:updated.status});res.json(updated);
});
app.get("/api/admin/users",auth,roles("ADMIN"),async(req,res)=>res.json(await prisma.user.findMany({select:{id:true,username:true,firstName:true,lastName:true,phone:true,role:true,createdAt:true},orderBy:{createdAt:"desc"}})));
app.post("/api/admin/users",auth,roles("ADMIN"),async(req,res)=>{
 const {username,password,firstName,lastName,phone,role}=req.body;
 if(!username||!password||password.length<8||!["COURIER","WAREHOUSE","ADMIN"].includes(role))return res.status(400).json({error:"اطلاعات یا نقش نامعتبر است"});
 const user=await prisma.user.create({data:{username,passwordHash:await bcrypt.hash(password,12),firstName,lastName,phone,role}});
 res.status(201).json(safeUser(user));
});
io.on("connection",socket=>socket.emit("connected",{ok:true}));
app.use((err,req,res,next)=>{console.error(err);res.status(500).json({error:"خطای داخلی سرور"});});
const port=process.env.PORT||3000;
server.listen(port,"0.0.0.0",()=>console.log(`Store running on port ${port}`));
process.on("SIGTERM",async()=>{await prisma.$disconnect();server.close(()=>process.exit(0));});
