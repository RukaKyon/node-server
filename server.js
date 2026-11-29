
require('dotenv').config();

const http = require('node:http');
const { Pool } = require('pg');
const session = require('express-session');
const connectPgSimple = require('connect-pg-simple');
const {
    randomBytes,
    scrypt: scryptCallback,
    timingSafeEqual
} = require('node:crypto');
const { promisify } = require('node:util');


// ================================================
// 1. 基本設定
// ================================================

const port = Number(process.env.PORT || 3000);
const isProduction = process.env.NODE_ENV === 'production';

if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URLが設定されていません');
}

if (!process.env.SESSION_SECRET ||
    process.env.SESSION_SECRET.length < 32) {
    throw new Error('SESSION_SECRETを32文字以上で設定してください');
}

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000
});

pool.on('error', error => {
    console.error('PostgreSQL pool error:', error);
});


// ================================================
// 2. セッション管理
// ================================================

const PgSession = connectPgSimple(session);

const cookieName = isProduction
    ? '__Host-board.sid'
    : 'board.sid';

const sessionMiddleware = session({
    name: cookieName,

    store: new PgSession({
        pool: pool,
        tableName: 'user_sessions',
        createTableIfMissing: true
    }),

    secret: process.env.SESSION_SECRET,

    resave: false,
    saveUninitialized: false,

    cookie: {
        httpOnly: true,
        secure: isProduction,
        sameSite: 'lax',
        path: '/',
        maxAge: 4 * 60 * 60 * 1000
    },

    proxy: isProduction
});

function regenerateSession(req) {
    return new Promise((resolve, reject) => {
        req.session.regenerate(error => {
            if (error) reject(error);
            else resolve();
        });
    });
}

function saveSession(req) {
    return new Promise((resolve, reject) => {
        req.session.save(error => {
            if (error) reject(error);
            else resolve();
        });
    });
}

function destroySession(req) {
    return new Promise((resolve, reject) => {
        req.session.destroy(error => {
            if (error) reject(error);
            else resolve();
        });
    });
}

// 現在のログインユーザーをデータベースから取得
async function getCurrentUser(req) {

    const sessionUser = req.session.user;

    if (!sessionUser || !sessionUser.id) {
        return null;
    }

    const result = await pool.query(
        `SELECT id, username, role
         FROM users
         WHERE id = $1`,
        [sessionUser.id]
    );

    const account = result.rows[0];

    if (!account) {
        await destroySession(req);
        return null;
    }

    // 権限変更があった場合はセッションを再生成
    if (sessionUser.role !== account.role) {

        await regenerateSession(req);

        req.session.user = {
            id: account.id,
            username: account.username,
            role: account.role
        };

        req.session.csrfToken =
            randomBytes(32).toString('hex');

        await saveSession(req);
    }

    return account;
}


// ================================================
// 3. パスワードのハッシュ化
// ================================================

// scryptの設定
const scrypt = promisify(scryptCallback);

const SCRYPT_N = 32768;
const SCRYPT_R = 8;
const SCRYPT_P = 3;

const scryptOptions = {
    N: SCRYPT_N,
    r: SCRYPT_R,
    p: SCRYPT_P,
    maxmem: 64 * 1024 * 1024
};

// パスワードをハッシュ化
async function hashPassword(password) {
    const salt = randomBytes(16);

    const hash = await scrypt(
        password,
        salt,
        64,
        scryptOptions
    );

    return [
        'scrypt',
        SCRYPT_N,
        SCRYPT_R,
        SCRYPT_P,
        salt.toString('hex'),
        hash.toString('hex')
    ].join('$');
}

// パスワードの照合
async function verifyPassword(password, storedHash) {
    const parts = storedHash.split('$');

    if (
        parts.length !== 6 ||
        parts[0] !== 'scrypt' ||
        Number(parts[1]) !== SCRYPT_N ||
        Number(parts[2]) !== SCRYPT_R ||
        Number(parts[3]) !== SCRYPT_P ||
        !/^[0-9a-f]{32}$/i.test(parts[4]) ||
        !/^[0-9a-f]{128}$/i.test(parts[5])
    ) {
        return false;
    }

    const salt = Buffer.from(parts[4], 'hex');
    const expectedHash = Buffer.from(parts[5], 'hex');

    const actualHash = await scrypt(
        password,
        salt,
        64,
        scryptOptions
    );

    return timingSafeEqual(actualHash, expectedHash);
}


// ================================================
// 4. HTML・HTTPの共通処理
// ================================================

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    })[char]);
}

function sendHtml(res, html, status = 200) {
    res.writeHead(status, {
        'Content-Type': 'text/html; charset=utf-8',
        'Cache-Control': 'no-store'
    });

    res.end(html);
}

function redirect(res, location = '/') {
    res.writeHead(303, {
        'Location': location,
        'Cache-Control': 'no-store'
    });

    res.end();
}

function sendText(res, message, status = 400) {
    res.writeHead(status, {
        'Content-Type': 'text/plain; charset=utf-8',
        'Cache-Control': 'no-store'
    });

    res.end(message);
}

function pageLayout(title, content) {
    return `
        <!DOCTYPE html>
        <html lang="ja">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport"
                  content="width=device-width, initial-scale=1">

            <title>${escapeHtml(title)}</title>

            <style>
                body {
                    max-width: 650px;
                    margin: 40px auto;
                    padding: 20px;
                    font-family: sans-serif;
                    background: #f5f5f5;
                    color: #222;
                }

                input, textarea {
                    width: 100%;
                    box-sizing: border-box;
                    padding: 11px;
                    margin: 8px 0 16px;
                    border: 1px solid #ccc;
                    border-radius: 5px;
                }

                textarea {
                    height: 110px;
                    resize: vertical;
                }

                button, .button {
                    display: inline-block;
                    padding: 10px 18px;
                    background: #2563eb;
                    color: white;
                    border: none;
                    border-radius: 5px;
                    text-decoration: none;
                    cursor: pointer;
                    font-size: 14px;
                }

                .secondary {
                    background: #64748b;
                }

                .danger {
                    background: #dc2626;
                }

                article {
                    background: white;
                    padding: 16px;
                    margin-top: 15px;
                    border-radius: 8px;
                }

                article h3 {
                    margin-top: 0;
                }

                .muted {
                    color: #64748b;
                    font-size: 13px;
                }

                .error {
                    color: #dc2626;
                    background: #fee2e2;
                    padding: 10px;
                    border-radius: 5px;
                }

                .nav {
                    display: flex;
                    align-items: center;
                    justify-content: space-between;
                    flex-wrap: wrap;
                    gap: 12px;
                    margin-bottom: 25px;
                }

                .actions {
                    display: flex;
                    gap: 8px;
                    align-items: center;
                    flex-wrap: wrap;
                }

                .actions form {
                    margin: 0;
                }

                .actions button {
                    margin: 0;
                }

                hr {
                    border: 0;
                    border-top: 1px solid #eee;
                    margin-top: 15px;
                }

                a {
                    color: #2563eb;
                }
            </style>
        </head>

        <body>
            ${content}
        </body>
        </html>
    `;
}


// ================================================
// 5. CSRF対策
// ================================================

function getCsrfToken(req) {
    if (!req.session.csrfToken) {
        req.session.csrfToken = randomBytes(32).toString('hex');
    }

    return req.session.csrfToken;
}

function csrfField(token) {
    return `
        <input type="hidden" name="_csrf"
               value="${escapeHtml(token)}">
    `;
}

function verifyCsrf(req, formData) {
    const expected = req.session.csrfToken || '';
    const provided = formData.get('_csrf') || '';

    if (!expected || !provided) {
        return false;
    }

    const a = Buffer.from(expected);
    const b = Buffer.from(provided);

    return a.length === b.length &&
        timingSafeEqual(a, b);
}


// ================================================
// 6. フォームデータの受信
// ================================================

function readFormData(req) {

    const contentType = req.headers['content-type'] || '';

    if (!contentType.toLowerCase().startsWith(
        'application/x-www-form-urlencoded'
    )) {
        const error = new Error('Unsupported Media Type');
        error.statusCode = 415;
        throw error;
    }

    return new Promise((resolve, reject) => {

        const chunks = [];
        let size = 0;
        let tooLarge = false;

        req.on('data', chunk => {
            size += chunk.length;

            if (size > 12 * 1024) {
                tooLarge = true;
                return;
            }

            if (!tooLarge) {
                chunks.push(chunk);
            }
        });

        req.on('end', () => {
            if (tooLarge) {
                const error = new Error('Request too large');
                error.statusCode = 413;
                reject(error);
                return;
            }

            resolve(new URLSearchParams(
                Buffer.concat(chunks).toString('utf8')
            ));
        });

        req.on('error', reject);
    });
}


// ================================================
// 7. ログイン・登録画面
// ================================================

function renderAuthPage(req, type, error = '') {

    const isRegister = type === 'register';
    const csrf = getCsrfToken(req);

    const errorMessages = {
        invalid: 'ユーザー名またはパスワードが正しくありません。',
        taken: 'そのユーザー名はすでに使用されています。',
        input: '入力内容を確認してください。',
        failed: '処理に失敗しました。もう一度お試しください。'
    };

    const errorHtml = errorMessages[error]
        ? `<p class="error">${escapeHtml(errorMessages[error])}</p>`
        : '';

    const content = `
        <h1>${isRegister ? 'ユーザー登録' : 'ログイン'}</h1>

        ${errorHtml}

        <form method="POST"
              action="${isRegister ? '/register' : '/login'}">

            ${csrfField(csrf)}

            <label>ユーザー名</label>

            <input
                type="text"
                name="username"
                minlength="3"
                maxlength="20"
                pattern="[A-Za-z0-9_]{3,20}"
                autocomplete="username"
                required
            >

            <label>パスワード</label>

            <input
                type="password"
                name="password"
                autocomplete="${isRegister
                    ? 'new-password'
                    : 'current-password'}"
                required
            >

            ${isRegister
                ? '<p class="muted">ユーザー名は半角英数字と_のみ、3～20文字。パスワードは12文字以上です。</p>'
                : ''}

            <button type="submit">
                ${isRegister ? '登録する' : 'ログインする'}
            </button>
        </form>

        <p>
            ${isRegister
                ? 'すでにアカウントをお持ちですか？'
                : 'アカウントをお持ちでないですか？'}

            <a href="${isRegister ? '/login' : '/register'}">
                ${isRegister ? 'ログイン' : 'ユーザー登録'}
            </a>
        </p>

        <p><a href="/">掲示板に戻る</a></p>
    `;

    return pageLayout(
        isRegister ? 'ユーザー登録' : 'ログイン',
        content
    );
}

// ================================================
// 8. ログインセッションの作成
// ================================================

async function establishLogin(req, user) {

    // ログイン時にセッションIDを再生成
    await regenerateSession(req);

    req.session.user = {
        id: user.id,
        username: user.username,
        role: user.role
    };

    req.session.csrfToken = randomBytes(32).toString('hex');

    await saveSession(req);
}


// ================================================
// 9. 掲示板画面
// ================================================

async function renderHome(req, user) {

    const csrf = user ? getCsrfToken(req) : '';

    const result = await pool.query(`
        SELECT
            p.id,
            p.name,
            p.message,
            p.user_id,
            p.created_at,
            u.username
        FROM posts p
        LEFT JOIN users u ON p.user_id = u.id
        ORDER BY p.id DESC
        LIMIT 50
    `);

    const posts = result.rows;

    const userArea = user
        ? `
            <div class="nav">
                <span>
                    ログイン中：
                    <strong>${escapeHtml(user.username)}</strong>
                </span>

                <div class="actions">

                    ${user.role === 'admin'
                        ? `<a class="button secondary"
                              href="/admin">
                              管理画面
                           </a>`
                        : ''}

                    <form action="/logout" method="POST">
                        ${csrfField(csrf)}

                        <button class="secondary">
                            ログアウト
                        </button>
                    </form>

                </div>
            </div>
        `
        : `
            <div class="nav">
                <span>ゲストとして閲覧中</span>

                <div>
                    <a href="/login">ログイン</a>
                    |
                    <a href="/register">ユーザー登録</a>
                </div>
            </div>
        `;


    const composer = user
        ? `
            <h2>メッセージを投稿する</h2>

            <form action="/post" method="POST">
                ${csrfField(csrf)}

                <label>メッセージ</label>

                <textarea
                    name="message"
                    maxlength="300"
                    required
                ></textarea>

                <button type="submit">投稿する</button>
            </form>
        `
        : `
            <p>
                投稿するには
                <a href="/login">ログイン</a>
                してください。
            </p>
        `;

    const postList = posts.map(post => {

        const isOwner = user &&
            post.user_id !== null &&
            String(post.user_id) === String(user.id);

        const displayName = post.username || post.name;

        const controls = isOwner
            ? `
                <div class="actions">
                    <a class="button secondary"
                       href="/posts/${post.id}/edit">
                        編集
                    </a>

                    <form
                        action="/posts/${post.id}/delete"
                        method="POST"
                        onsubmit="return confirm('この投稿を削除しますか？');"
                    >
                        ${csrfField(csrf)}

                        <button class="danger" type="submit">
                            削除
                        </button>
                    </form>
                </div>
            `
            : '';

        return `
            <article>
                <h3>${escapeHtml(displayName)}</h3>

                <p>
                    ${escapeHtml(post.message)
                        .replace(/\r?\n/g, '<br>')}
                </p>

                <small class="muted">
                    投稿日時：
                    ${escapeHtml(new Date(post.created_at)
                        .toLocaleString('ja-JP', {
                            timeZone: 'Asia/Tokyo'
                        }))}
                </small>

                ${post.user_id === null
                    ? '<p class="muted">旧投稿</p>'
                    : ''}

                ${controls}
            </article>
        `;
    }).join('');

    const content = `
        <h1>ひとこと掲示板</h1>

        ${userArea}

        ${composer}

        <hr>

        <h2>投稿一覧（${posts.length}件）</h2>

        ${postList || '<p>まだ投稿はありません。</p>'}
    `;

    return pageLayout('ひとこと掲示板', content);
}


// ================================================
// 管理者ダッシュボード
// ================================================

async function renderAdminPage(req, user) {

    const csrf = getCsrfToken(req);

    // 投稿を取得
    const postResult = await pool.query(`
        SELECT
            p.id,
            p.name,
            p.message,
            p.user_id,
            p.created_at,
            u.username
        FROM posts p
        LEFT JOIN users u ON p.user_id = u.id
        ORDER BY p.id DESC
        LIMIT 100
    `);

    // ユーザーを取得
    const userResult = await pool.query(`
        SELECT id, username, role, created_at
        FROM users
        ORDER BY id DESC
        LIMIT 100
    `);

    const posts = postResult.rows;
    const users = userResult.rows;

    // 投稿一覧
    const postList = posts.map(post => {

        const author = post.username || post.name;

        return `
            <article>
                <h3>${escapeHtml(author)}</h3>

                <p>
                    ${escapeHtml(post.message)
                        .replace(/\r?\n/g, '<br>')}
                </p>

                <small class="muted">
                    投稿ID：${escapeHtml(post.id)}
                </small>

                <div class="actions">
                    <form
                        action="/admin/posts/${post.id}/delete"
                        method="POST"
                        onsubmit="return confirm('この投稿を削除しますか？');"
                    >
                        ${csrfField(csrf)}

                        <button class="danger" type="submit">
                            投稿を削除
                        </button>
                    </form>
                </div>
            </article>
        `;
    }).join('');

    // ユーザー一覧
    const userList = users.map(account => `
        <article>
            <strong>${escapeHtml(account.username)}</strong>

            <p>
                ユーザーID：${escapeHtml(account.id)}
            </p>

            <p>
                権限：
                ${account.role === 'admin'
                    ? '<strong>管理者</strong>'
                    : '一般ユーザー'}
            </p>
        </article>
    `).join('');

    const content = `
        <div class="nav">
            <h1>管理者ダッシュボード</h1>
            <a href="/">掲示板に戻る</a>
        </div>

        <p>
            ログイン中：
            <strong>${escapeHtml(user.username)}</strong>
            （管理者）
        </p>

        <hr>

        <h2>投稿管理（${posts.length}件）</h2>

        ${postList || '<p>投稿はありません。</p>'}

        <hr>

        <h2>ユーザー管理（${users.length}件）</h2>

        ${userList || '<p>ユーザーはいません。</p>'}
    `;

    return pageLayout('管理者ダッシュボード', content);
}


// ================================================
// 10. 投稿編集画面
// ================================================

async function renderEditPage(req, post) {

    const csrf = getCsrfToken(req);

    const content = `
        <h1>投稿を編集する</h1>

        <form action="/posts/${post.id}/edit" method="POST">

            ${csrfField(csrf)}

            <label>メッセージ</label>

            <textarea
                name="message"
                maxlength="300"
                required
            >${escapeHtml(post.message)}</textarea>

            <button type="submit">変更を保存する</button>

            <a class="button secondary" href="/">
                戻る
            </a>
        </form>
    `;

    return pageLayout('投稿編集', content);
}

// ================================================
// 11. HTTPリクエストの処理
// ================================================

async function handleRequest(req, res) {

    res.setHeader('Cache-Control', 'no-store');

    const pathname = new URL(
        req.url,
        'http://localhost'
    ).pathname;

    // セッション内のユーザーIDを使って、DBから最新の権限を取得
    const currentUser = await getCurrentUser(req);


    // --------------------------------------------
    // GET /
    // --------------------------------------------

    if (req.method === 'GET' && pathname === '/') {
        const html = await renderHome(req, currentUser);
        sendHtml(res, html);
        return;
    }


    // --------------------------------------------
    // GET /admin
    // 管理者専用ダッシュボード
    // --------------------------------------------

    if (req.method === 'GET' && pathname === '/admin') {

        if (!currentUser) {
            redirect(res, '/login');
            return;
        }

        if (currentUser.role !== 'admin') {
            sendText(res, '管理者権限が必要です。', 403);
            return;
        }

        const html = await renderAdminPage(req, currentUser);
        sendHtml(res, html);
        return;
    }


    // --------------------------------------------
    // GET /register
    // --------------------------------------------

    if (req.method === 'GET' && pathname === '/register') {

        if (currentUser) {
            redirect(res);
            return;
        }

        const html = renderAuthPage(
            req,
            'register',
            new URL(req.url, 'http://localhost')
                .searchParams.get('error')
        );

        sendHtml(res, html);
        return;
    }


    // --------------------------------------------
    // GET /login
    // --------------------------------------------

    if (req.method === 'GET' && pathname === '/login') {

        if (currentUser) {
            redirect(res);
            return;
        }

        const html = renderAuthPage(
            req,
            'login',
            new URL(req.url, 'http://localhost')
                .searchParams.get('error')
        );

        sendHtml(res, html);
        return;
    }


    // --------------------------------------------
    // GET /posts/:id/edit
    // 自分の投稿だけ編集画面を表示
    // --------------------------------------------

    const editGet = pathname.match(
        /^\/posts\/(\d+)\/edit$/
    );

    if (req.method === 'GET' && editGet) {

        if (!currentUser) {
            redirect(res, '/login');
            return;
        }

        const result = await pool.query(
            `SELECT id, message
             FROM posts
             WHERE id = $1 AND user_id = $2`,
            [editGet[1], currentUser.id]
        );

        if (result.rowCount === 0) {
            sendText(res, '投稿が見つからないか、編集する権限がありません。', 404);
            return;
        }

        const html = await renderEditPage(req, result.rows[0]);
        sendHtml(res, html);
        return;
    }


    // --------------------------------------------
    // POSTリクエスト
    // --------------------------------------------

    if (req.method === 'POST') {

        const form = await readFormData(req);

        // すべてのPOST処理でCSRFトークンを確認
        if (!verifyCsrf(req, form)) {
            sendText(res, '不正なリクエストです。ページを再読み込みしてください。', 403);
            return;
        }


        // ----------------------------------------
        // POST /admin/posts/:id/delete
        // 管理者による投稿削除
        // ----------------------------------------

        const adminDelete = pathname.match(
            /^\/admin\/posts\/(\d+)\/delete$/
        );

        if (adminDelete) {

            if (!currentUser) {
                redirect(res, '/login');
                return;
            }

            if (currentUser.role !== 'admin') {
                sendText(res, '管理者権限が必要です。', 403);
                return;
            }

            const result = await pool.query(
                `DELETE FROM posts
                 WHERE id = $1
                 RETURNING id`,
                [adminDelete[1]]
            );

            if (result.rowCount === 0) {
                sendText(res, '投稿が見つかりません。', 404);
                return;
            }

            console.log(
                '管理者による投稿削除:',
                currentUser.username,
                adminDelete[1]
            );

            redirect(res, '/admin');
            return;
        }


        // ----------------------------------------
        // POST /register
        // ----------------------------------------

        if (pathname === '/register') {

            if (currentUser) {
                redirect(res);
                return;
            }

            const username = (
                form.get('username') || ''
            ).trim().toLowerCase();

            const password = form.get('password') || '';

            if (
                !/^[a-z0-9_]{3,20}$/.test(username) ||
                Array.from(password).length < 12 ||
                Buffer.byteLength(password, 'utf8') > 256
            ) {
                redirect(res, '/register?error=input');
                return;
            }

            const passwordHash = await hashPassword(password);

            try {
                const result = await pool.query(
                    `INSERT INTO users (username, password_hash)
                     VALUES ($1, $2)
                     RETURNING id, username, role`,
                    [username, passwordHash]
                );

                await establishLogin(req, result.rows[0]);
                redirect(res);
                return;

            } catch (error) {

                if (error.code === '23505') {
                    redirect(res, '/register?error=taken');
                    return;
                }

                throw error;
            }
        }


        // ----------------------------------------
        // POST /login
        // ----------------------------------------

        if (pathname === '/login') {

            if (currentUser) {
                redirect(res);
                return;
            }

            const username = (
                form.get('username') || ''
            ).trim().toLowerCase();

            const password = form.get('password') || '';

            if (
                !/^[a-z0-9_]{3,20}$/.test(username) ||
                Buffer.byteLength(password, 'utf8') > 256
            ) {
                redirect(res, '/login?error=invalid');
                return;
            }

            const result = await pool.query(
                `SELECT id, username, password_hash, role
                 FROM users
                 WHERE username = $1`,
                [username]
            );

            const account = result.rows[0];

            if (
                !account ||
                !(await verifyPassword(password, account.password_hash))
            ) {
                redirect(res, '/login?error=invalid');
                return;
            }

            await establishLogin(req, account);
            redirect(res);
            return;
        }


        // ----------------------------------------
        // POST /logout
        // ----------------------------------------

        if (pathname === '/logout') {

            if (!currentUser) {
                redirect(res, '/login');
                return;
            }

            await destroySession(req);

            const clearCookie =
                `${cookieName}=; Path=/; HttpOnly; SameSite=Lax; Max-Age=0` +
                (isProduction ? '; Secure' : '');

            res.writeHead(303, {
                'Location': '/',
                'Cache-Control': 'no-store',
                'Set-Cookie': clearCookie
            });

            res.end();
            return;
        }


        // ここから先の投稿操作はログイン必須
        if (!currentUser) {
            redirect(res, '/login');
            return;
        }


        // ----------------------------------------
        // POST /post
        // 新規投稿
        // ----------------------------------------

        if (pathname === '/post') {

            const message = (
                form.get('message') || ''
            ).trim();

            if (!message || message.length > 300) {
                sendText(res, 'メッセージを確認してください。', 400);
                return;
            }

            await pool.query(
                `INSERT INTO posts (name, message, user_id)
                 VALUES ($1, $2, $3)`,
                [
                    currentUser.username,
                    message,
                    currentUser.id
                ]
            );

            redirect(res);
            return;
        }


        // ----------------------------------------
        // POST /posts/:id/edit
        // 自分の投稿の編集
        // ----------------------------------------

        const editPost = pathname.match(
            /^\/posts\/(\d+)\/edit$/
        );

        if (editPost) {

            const message = (
                form.get('message') || ''
            ).trim();

            if (!message || message.length > 300) {
                sendText(res, 'メッセージを確認してください。', 400);
                return;
            }

            const result = await pool.query(
                `UPDATE posts
                 SET message = $1
                 WHERE id = $2 AND user_id = $3
                 RETURNING id`,
                [
                    message,
                    editPost[1],
                    currentUser.id
                ]
            );

            if (result.rowCount === 0) {
                sendText(res, '投稿が見つからないか、編集する権限がありません。', 404);
                return;
            }

            redirect(res);
            return;
        }


        // ----------------------------------------
        // POST /posts/:id/delete
        // 自分の投稿の削除
        // ----------------------------------------

        const deletePost = pathname.match(
            /^\/posts\/(\d+)\/delete$/
        );

        if (deletePost) {

            const result = await pool.query(
                `DELETE FROM posts
                 WHERE id = $1 AND user_id = $2
                 RETURNING id`,
                [
                    deletePost[1],
                    currentUser.id
                ]
            );

            if (result.rowCount === 0) {
                sendText(res, '投稿が見つからないか、削除する権限がありません。', 404);
                return;
            }

            redirect(res);
            return;
        }
    }


    // --------------------------------------------
    // 404
    // --------------------------------------------

    sendText(res, '404 - ページが見つかりません', 404);
}


// ================================================
// 12. HTTPサーバの作成
// ================================================

const server = http.createServer((req, res) => {

    sessionMiddleware(req, res, error => {

        if (error) {
            console.error('Session error:', error);
            sendText(res, 'セッション処理でエラーが発生しました。', 500);
            return;
        }

        handleRequest(req, res).catch(error => {

            console.error('Request error:', error);

            if (!res.headersSent) {
                sendText(
                    res,
                    error.statusCode === 415
                        ? 'フォーム形式のリクエストを送信してください。'
                        : error.statusCode === 413
                            ? '送信データが大きすぎます。'
                            : 'サーバ内部でエラーが発生しました。',
                    error.statusCode || 500
                );
            } else {
                res.destroy();
            }
        });
    });
});


// ================================================
// 13. データベースの初期化・サーバ起動
// ================================================

async function startServer() {

    // ユーザーテーブル
    await pool.query(`
        CREATE TABLE IF NOT EXISTS users (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            username VARCHAR(20) NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    `);

    // ユーザーの権限カラムを追加
    await pool.query(`
        ALTER TABLE users
        ADD COLUMN IF NOT EXISTS role
        VARCHAR(10) NOT NULL DEFAULT 'user'
        CHECK (role IN ('user', 'admin'))
    `);

    // 投稿テーブル（既存テーブルがなければ作成）
    await pool.query(`
        CREATE TABLE IF NOT EXISTS posts (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            name VARCHAR(30) NOT NULL,
            message VARCHAR(300) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    `);

    // 既存の投稿テーブルにユーザーIDを追加
    await pool.query(`
        ALTER TABLE posts
        ADD COLUMN IF NOT EXISTS user_id BIGINT
        REFERENCES users(id) ON DELETE SET NULL
    `);

    // ユーザーごとの投稿検索を高速化
    await pool.query(`
        CREATE INDEX IF NOT EXISTS posts_user_id_idx
        ON posts(user_id)
    `);

    console.log('PostgreSQL connected');
    console.log('Users table is ready');
    console.log('Posts table is ready');

    server.listen(port, '0.0.0.0', () => {
        console.log(`Server running on port ${port}`);
    });
}

startServer().catch(async error => {

    console.error('Server startup failed:', error.message);

    await pool.end();

    process.exit(1);
});
