
// --------------------------------
// 1. ライブラリと環境変数
// --------------------------------

require('dotenv').config();

const http = require('node:http');
const { Pool } = require('pg');

const port = Number(process.env.PORT || 3000);

if (!process.env.DATABASE_URL) {
    throw new Error('DATABASE_URLが設定されていません');
}


// --------------------------------
// 2. PostgreSQLへの接続
// --------------------------------

const pool = new Pool({
    connectionString: process.env.DATABASE_URL,
    max: 5,
    idleTimeoutMillis: 30000,
    connectionTimeoutMillis: 5000
});

pool.on('error', (error) => {
    console.error('PostgreSQL pool error:', error);
});


// --------------------------------
// 3. HTMLの安全な表示
// --------------------------------

function escapeHtml(value) {
    return String(value).replace(/[&<>"']/g, char => ({
        '&': '&amp;',
        '<': '&lt;',
        '>': '&gt;',
        '"': '&quot;',
        "'": '&#39;'
    })[char]);
}


// 投稿日時の表示
function formatDate(value) {
    return new Date(value).toLocaleString('ja-JP', {
        timeZone: 'Asia/Tokyo'
    });
}


// --------------------------------
// 4. 投稿一覧ページの生成
// --------------------------------

async function createPage() {

    // PostgreSQLから投稿を取得
    const result = await pool.query(`
        SELECT id, name, message, created_at
        FROM posts
        ORDER BY id DESC
        LIMIT 50
    `);

    const posts = result.rows;

    const postList = posts.map(post => `
        <article>
            <h3>${escapeHtml(post.name)}</h3>

            <p>
                ${escapeHtml(post.message).replace(/\r?\n/g, '<br>')}
            </p>

            <small>
                投稿日時：${escapeHtml(formatDate(post.created_at))}
            </small>

            <hr>
        </article>
    `).join('');

    return `
        <!DOCTYPE html>
        <html lang="ja">
        <head>
            <meta charset="UTF-8">
            <meta name="viewport" content="width=device-width, initial-scale=1">

            <title>ひとこと掲示板</title>

            <style>
                body {
                    max-width: 600px;
                    margin: 40px auto;
                    padding: 20px;
                    font-family: sans-serif;
                    background: #f5f5f5;
                }

                input, textarea {
                    width: 100%;
                    padding: 10px;
                    margin: 8px 0 16px;
                    box-sizing: border-box;
                }

                textarea {
                    height: 100px;
                }

                button {
                    padding: 10px 25px;
                    background: #2563eb;
                    color: white;
                    border: none;
                    cursor: pointer;
                }

                article {
                    background: white;
                    padding: 15px;
                    margin-top: 15px;
                    border-radius: 8px;
                }
            </style>
        </head>

        <body>
            <h1>ひとこと掲示板</h1>

            <h2>メッセージを投稿する</h2>

            <form action="/post" method="POST">

                <label>名前</label>

                <input
                    type="text"
                    name="name"
                    maxlength="30"
                    required
                >

                <label>メッセージ</label>

                <textarea
                    name="message"
                    maxlength="300"
                    required
                ></textarea>

                <button type="submit">投稿する</button>

            </form>

            <h2>投稿一覧（${posts.length}件）</h2>

            ${postList || '<p>まだ投稿はありません。</p>'}

        </body>
        </html>
    `;
}


// --------------------------------
// 5. POSTデータの読み込み
// --------------------------------

function readRequestBody(req) {

    return new Promise((resolve, reject) => {

        const chunks = [];
        let size = 0;
        let tooLarge = false;

        req.on('data', chunk => {

            size += chunk.length;

            if (size > 10 * 1024) {
                tooLarge = true;
                return;
            }

            if (!tooLarge) {
                chunks.push(chunk);
            }
        });

        req.on('end', () => {

            if (tooLarge) {
                const error = new Error('投稿データが大きすぎます');
                error.statusCode = 413;
                reject(error);
                return;
            }

            resolve(
                Buffer.concat(chunks).toString('utf8')
            );
        });

        req.on('error', reject);
    });
}


// --------------------------------
// 6. HTTPサーバ
// --------------------------------

const server = http.createServer(async (req, res) => {

    try {

        const pathname = new URL(
            req.url,
            'http://localhost'
        ).pathname;


        // トップページ
        if (req.method === 'GET' && pathname === '/') {

            const html = await createPage();

            res.writeHead(200, {
                'Content-Type': 'text/html; charset=utf-8'
            });

            res.end(html);
            return;
        }


        // --------------------------------
        // 7. 投稿データの受信
        // --------------------------------

        if (req.method === 'POST' && pathname === '/post') {

            const contentType = req.headers['content-type'] || '';

            if (!contentType.toLowerCase().startsWith(
                'application/x-www-form-urlencoded'
            )) {
                res.writeHead(415);
                res.end('Unsupported Media Type');
                return;
            }

            const rawBody = await readRequestBody(req);

            const formData = new URLSearchParams(rawBody);

            const name = (formData.get('name') || '').trim();
            const message = (formData.get('message') || '').trim();


            // 入力内容の確認
            if (
                !name ||
                !message ||
                name.length > 30 ||
                message.length > 300
            ) {
                res.writeHead(400, {
                    'Content-Type': 'text/plain; charset=utf-8'
                });

                res.end('入力内容を確認してください');
                return;
            }


            // --------------------------------
            // 8. PostgreSQLに投稿を保存
            // --------------------------------

            await pool.query(
                `INSERT INTO posts (name, message)
                 VALUES ($1, $2)`,
                [name, message]
            );

            console.log('新しい投稿:', name, message);


            // 投稿後にトップページへ戻る
            res.writeHead(303, {
                'Location': '/'
            });

            res.end();
            return;
        }


        // 404エラー
        res.writeHead(404, {
            'Content-Type': 'text/plain; charset=utf-8'
        });

        res.end('404 - ページが見つかりません');

    } catch (error) {

        console.error('Request error:', error);

        if (!res.headersSent) {

            res.writeHead(error.statusCode || 500, {
                'Content-Type': 'text/plain; charset=utf-8'
            });
        }

        res.end(
            error.statusCode === 413
                ? '投稿データが大きすぎます'
                : 'サーバ内部でエラーが発生しました'
        );
    }
});


// --------------------------------
// 9. データベース初期化とサーバ起動
// --------------------------------

async function startServer() {

    // 投稿テーブルを作成
    await pool.query(`
        CREATE TABLE IF NOT EXISTS posts (
            id BIGINT GENERATED ALWAYS AS IDENTITY PRIMARY KEY,
            name VARCHAR(30) NOT NULL,
            message VARCHAR(300) NOT NULL,
            created_at TIMESTAMPTZ NOT NULL DEFAULT CURRENT_TIMESTAMP
        )
    `);

    console.log('PostgreSQL connected');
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
