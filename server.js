require('dotenv').config();

const express = require('express');
const session = require('express-session');
const path = require('path');
const bcrypt = require('bcryptjs');
const mysql = require('mysql2/promise');

const app = express();

const PORT = Number(process.env.PORT || 3000);

const DB_CONFIG = {
    host: process.env.DB_HOST || 'mysql',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'bismark',
    password: process.env.DB_PASSWORD || 'bismark_dev_password',
    database: process.env.DB_NAME || 'bismark_price',
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
};


const pool = mysql.createPool(DB_CONFIG);


// =========================
// Middleware
// =========================

app.use(express.urlencoded({ extended: true }));
app.use(express.json());

app.use(express.static(
    path.join(__dirname, 'public')
));


app.use(session({
    secret: process.env.SESSION_SECRET || 'local-dev-change-me',
    resave: false,
    saveUninitialized: false,

    cookie: {
        httpOnly: true,
        sameSite: 'lax',
        secure: false,
        maxAge: 1000 * 60 * 60 * 8
    }
}));



// =========================
// Database Retry
// =========================

async function waitForDatabase() {

    let retries = 30;

    while (retries > 0) {

        try {

            await pool.query('SELECT 1');

            console.log('✅ Database connected');

            return;

        } catch (error) {

            retries--;

            console.log(
                `⏳ Waiting for MySQL... (${30 - retries}/30)`
            );

            await new Promise(resolve =>
                setTimeout(resolve, 5000)
            );
        }
    }


    throw new Error(
        'Database unavailable after retries'
    );
}




// =========================
// Admin Bootstrap
// =========================

async function ensureAdminUser() {

    try {

        const email =
            process.env.ADMIN_EMAIL;

        const password =
            process.env.ADMIN_PASSWORD;


        if (!email || !password) {

            console.log(
                '⚠ Admin credentials not configured'
            );

            return;
        }


        const [existing] =
            await pool.execute(
                'SELECT id FROM users WHERE email=? LIMIT 1',
                [email]
            );


        if(existing.length){

            console.log(
                '✅ Admin already exists'
            );

            return;
        }



        const hash =
            await bcrypt.hash(password,12);



        await pool.execute(
`
INSERT INTO users
(name,email,password,role)
VALUES (?,?,?,'admin')
`,
[
    process.env.ADMIN_NAME ||
    'Bismark Admin',

    email,

    hash
]
);



        console.log(
            '✅ Admin user created'
        );



    } catch(error){

        console.error(
            'Admin bootstrap error:',
            error.message
        );

    }

}





// =========================
// Routes
// =========================


app.get('/',(req,res)=>{

    if(req.session.user)
        return res.redirect('/admin/dashboard');


    res.redirect('/admin/login');

});





app.get('/health',
async(req,res)=>{

    try{

        await pool.query(
            'SELECT 1'
        );


        res.json({

            status:'ok',
            database:'ok',
            service:
            'bismark-price-control'

        });


    }catch(error){


        res.status(503)
        .json({

            status:'error',
            database:'down'

        });

    }

});






app.get('/admin/login',
(req,res)=>{

    res.sendFile(
        path.join(
            __dirname,
            'public',
            'admin',
            'login.html'
        )
    );

});







app.post('/admin/login',
async(req,res)=>{


    const {
        email,
        password
    } = req.body;



    if(!email || !password)
        return res.redirect(
            '/admin/login?error=1'
        );



    try{


        const [rows] =
        await pool.execute(
`
SELECT 
id,
name,
email,
password,
role

FROM users

WHERE email=?

LIMIT 1
`,
[email]
);



        const user = rows[0];


        const valid =
            user &&
            await bcrypt.compare(
                password,
                user.password
            );



        await pool.execute(
`
INSERT INTO login_logs
(
user_id,
ip_address,
user_agent,
success
)

VALUES (?,?,?,?)
`,
[
user?.id || null,

req.ip,

req.get('user-agent') || null,

Boolean(valid)

]
);




        if(!valid){

            return res.redirect(
                '/admin/login?error=1'
            );

        }




        req.session.user={

            id:user.id,

            name:user.name,

            email:user.email,

            role:user.role

        };




        res.redirect(
            '/admin/dashboard'
        );



    }catch(error){


        console.error(
            'Login error:',
            error
        );


        res.status(500)
        .send(
            'Login failed'
        );

    }


});






function auth(req,res,next){

    if(!req.session.user)
        return res.redirect(
            '/admin/login'
        );


    next();

}







app.get('/admin/dashboard',
auth,
(req,res)=>{


    res.sendFile(
        path.join(
            __dirname,
            'public',
            'admin',
            'dashboard.html'
        )
    );


});







app.post('/admin/logout',
(req,res)=>{


    req.session.destroy(()=>{

        res.redirect(
            '/admin/login'
        );

    });


});




// =========================
// Start
// =========================

async function start(){


    await waitForDatabase();


    await ensureAdminUser();



    app.listen(
        PORT,
        ()=>{

            console.log(
`
🚀 Bismark Price Control
Running:
http://localhost:${PORT}
`
            );

        }
    );


}



start()
.catch(error=>{


    console.error(
        'Fatal:',
        error
    );


    process.exit(1);


});




// Graceful shutdown

process.on(
'SIGTERM',
async()=>{

    console.log(
        'Stopping server...'
    );


    await pool.end();


    process.exit(0);

});
