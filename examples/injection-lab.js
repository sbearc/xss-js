// Local-lab sample for inject-scan demos. Every pattern below is a
// DETECTION candidate in dead sample code — nothing here runs against
// any real target, and a hit is "potential", never "confirmed".
const express = require('express');
const _ = require('lodash');
const ejs = require('ejs');
const app = express();

app.get('/search', (req, res) => {
  const q = req.query.q;
  db.query("SELECT * FROM items WHERE name = '" + q + "'");       // SQL concatenation
  res.send(`<div>${q}</div>`);                                    // HTML reflection
});

app.get('/go', (req, res) => {
  res.redirect(req.query.next);                                   // open redirect candidate
  res.setHeader('X-Lang', req.query.lang);                        // CRLF candidate
});

app.get('/file', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', req.query.file));   // path traversal candidate
});

app.post('/profile', (req, res) => {
  const merged = _.merge({}, JSON.parse(req.body));               // prototype pollution candidate
  const html = ejs.render(req.body.template, {});                 // SSTI candidate (EJS)
  res.send(html);
});

app.get('/avatar', (req, res) => {
  const svg = req.query.svg;                                      // SVG content candidate
  res.type('image/svg+xml').send(svg);
});
