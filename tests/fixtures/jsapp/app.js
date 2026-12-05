const express = require('express');
const { exec } = require('child_process');
const fs = require('fs');
const path = require('path');
const users = require('./routes/users');
const app = express();

app.get('/ping', (req, res) => {
  const host = req.query.host;
  exec('ping -c 1 ' + host, (err, out) => res.send(out));
});

app.get('/file', function (req, res) {
  const name = req.query.name;
  const full = path.join(__dirname, 'public', name);
  fs.readFile(full, 'utf8', (err, data) => res.end(data));
});

app.get('/safe', (req, res) => {
  const n = parseInt(req.query.n, 10);
  exec('seq ' + n);
  res.status(200).send({ ok: true });
});

app.get('/go', (req, res) => {
  const { next } = req.query;
  res.redirect(next);
});

app.get('/hello', (req, res) => {
  res.status(200).send(`<h1>Hello ${req.query.name}</h1>`);
});

app.post('/users', users.create);

const m = /a(b)/.exec('ab');
app.listen(3000);
