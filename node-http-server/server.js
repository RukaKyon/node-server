
const http = require('node:http');

const port = process.env.PORT || 3000;
const hostname = '0.0.0.0';

const server = http.createServer((req, res) => {

    const pathname = new URL(
        req.url,
        'http://localhost'
    ).pathname;

    console.log(`${req.method} ${pathname}`);

    // トップページ
    if (req.method === 'GET' && pathname === '/') {
        res.writeHead(200, {
            'Content-Type': 'text/html; charset=utf-8'
        });

        res.end(`
            <!DOCTYPE html>
            <html lang="ja">
            <head>
                <meta charset="UTF-8">
                <title>My HTTP Server</title>
            </head>
            <body>
                <h1>HTTPサーバが動いています！</h1>
                <p>Renderで公開されたWebページです。</p>
            </body>
            </html>
        `);

        return;
    }

    // API
    if (req.method === 'GET' && pathname === '/api/message') {
        res.writeHead(200, {
            'Content-Type': 'application/json; charset=utf-8'
        });

        res.end(JSON.stringify({
            message: 'サーバからの応答です！'
        }));

        return;
    }

    // 404エラー
    res.writeHead(404, {
        'Content-Type': 'text/plain; charset=utf-8'
    });

    res.end('404 - ページが見つかりません');

});

server.listen(port, hostname, () => {
    console.log(`Server running on port ${port}`);
});
