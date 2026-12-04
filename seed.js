import { PrismaClient } from "@prisma/client";
import bcrypt from "bcryptjs";
const prisma = new PrismaClient();
const cats = ["لبنیات","کنسرو و رب","خشکبار و حبوبات","روغن و مواد غذایی"];
const data = [
 ["شیر پرچرب","دامداران (نمونه)","لبنیات",42000,24,"🥛","شیر پاستوریزه پرچرب، حجم ۱ لیتر.",0,12],
 ["رب گوجه‌فرنگی","طبیعت (نمونه)","کنسرو و رب",68000,18,"🥫","رب گوجه‌فرنگی، قوطی ۸۰۰ گرمی.",-3,42],
 ["روغن مایع","لادن (نمونه)","روغن و مواد غذایی",155000,12,"🫗","روغن مایع آفتابگردان، بطری ۱.۵ لیتری.",-4,78],
 ["برنج ایرانی","هاشمی (نمونه)","خشکبار و حبوبات",890000,9,"🍚","برنج ایرانی، کیسه ۱۰ کیلوگرمی.",2,112],
 ["ماست پرچرب","میهن (نمونه)","لبنیات",59000,16,"🥣","ماست پرچرب، ظرف ۹۰۰ گرمی.",-2,148],
 ["لوبیا چیتی","گلستان (نمونه)","خشکبار و حبوبات",115000,21,"🫘","لوبیا چیتی پاک‌شده، بسته ۹۰۰ گرمی.",1,190],
 ["رب گوجه شیشه‌ای","یک و یک (نمونه)","کنسرو و رب",74000,7,"🍅","رب گوجه‌فرنگی در بسته شیشه‌ای.",-5,230],
 ["پنیر سفید","کاله (نمونه)","لبنیات",76000,14,"🧀","پنیر سفید ایرانی، بسته ۴۰۰ گرمی.",0,280]
];
for (const name of cats) await prisma.category.upsert({where:{name},update:{},create:{name}});
for (const [name,brand,cat,price,stock,emoji,description,pitch,yaw] of data) {
 const category=await prisma.category.findUnique({where:{name:cat}});
 await prisma.product.upsert({where:{id:`demo-${name}`},update:{},create:{id:`demo-${name}`,name,brand,categoryId:category.id,price,stock,emoji,description,pitch,yaw}});
}
// Create the first administrator only when credentials are explicitly provided.
// Never ship a publicly-known default admin password.
if(process.env.INITIAL_ADMIN_USERNAME && process.env.INITIAL_ADMIN_PASSWORD){
 if(process.env.INITIAL_ADMIN_PASSWORD.length<12) throw new Error("INITIAL_ADMIN_PASSWORD must be at least 12 characters");
 const hash=await bcrypt.hash(process.env.INITIAL_ADMIN_PASSWORD,12);
 await prisma.user.upsert({where:{username:process.env.INITIAL_ADMIN_USERNAME},update:{},create:{username:process.env.INITIAL_ADMIN_USERNAME,passwordHash:hash,firstName:process.env.INITIAL_ADMIN_FIRST_NAME||"مدیر",lastName:process.env.INITIAL_ADMIN_LAST_NAME||"فروشگاه",phone:process.env.INITIAL_ADMIN_PHONE||"",role:"ADMIN"}});
 console.log("Initial administrator created/verified from environment variables.");
}else{
 console.log("No initial admin created. Set INITIAL_ADMIN_USERNAME and INITIAL_ADMIN_PASSWORD securely to create one.");
}
await prisma.$disconnect();
