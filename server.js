const express = require('express'), { Pool } = require('pg'), bcrypt = require('bcryptjs'), jwt = require('jsonwebtoken');
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
const SECRET = process.env.JWT_SECRET || 'ganti-rahasia-ini';
const MAX_GRADE = +process.env.MAX_GRADE || 12;
const app = express(); app.use(express.json()); app.use(express.static('public'));

const q = (s, p) => pool.query(s, p).then(r => r.rows);
const wrap = f => (req, res) => f(req, res).catch(e => res.status(e.status || 500).json({ error: e.message }));
const fail = (m, status = 400) => { const e = new Error(m); e.status = status; throw e; };
const auth = (req, res, next) => { try { req.user = jwt.verify((req.headers.authorization || '').slice(7), SECRET); next(); } catch { res.status(401).json({ error: 'Silakan login' }); } };
const admin = (req, res, next) => req.user.role === 'admin' ? next() : res.status(403).json({ error: 'Hanya admin yang boleh' });
const DAY = `(t.created_at AT TIME ZONE 'Asia/Jakarta')::date`;
const SIGNED = `CASE WHEN t.type='setor' THEN t.amount ELSE -t.amount END`;
// Tanggal transaksi pilihan admin + jam saat ini (WIB); kosong = sekarang
const AT = n => `CASE WHEN $${n}::date IS NULL THEN now() ELSE ($${n}::date + (now() AT TIME ZONE 'Asia/Jakarta')::time) AT TIME ZONE 'Asia/Jakarta' END`;
const nowWib = () => new Date(Date.now() + 7 * 36e5).toISOString().slice(0, 10);
const okDate = d => /^\d{4}-\d{2}-\d{2}$/.test(d || '') ? d : null;

async function init() {
  await q(`CREATE TABLE IF NOT EXISTS users(id SERIAL PRIMARY KEY, username TEXT UNIQUE NOT NULL, password_hash TEXT NOT NULL, role TEXT NOT NULL DEFAULT 'user')`);
  await q(`CREATE TABLE IF NOT EXISTS students(id SERIAL PRIMARY KEY, name TEXT NOT NULL, address TEXT, grade INT NOT NULL, section TEXT DEFAULT '', academic_year TEXT NOT NULL, active BOOLEAN DEFAULT true)`);
  await q(`CREATE TABLE IF NOT EXISTS transactions(id SERIAL PRIMARY KEY, student_id INT NOT NULL REFERENCES students(id), type TEXT NOT NULL CHECK(type IN ('setor','tarik')), method TEXT NOT NULL DEFAULT 'tunai', amount BIGINT NOT NULL CHECK(amount>0), note TEXT, created_at TIMESTAMPTZ DEFAULT now(), created_by TEXT)`);
  if (!(await q('SELECT 1 FROM users LIMIT 1')).length) {
    const u = process.env.ADMIN_USER || 'admin', p = process.env.ADMIN_PASS || 'admin123';
    await q('INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3)', [u, await bcrypt.hash(p, 10), 'admin']);
    console.log('Admin awal dibuat:', u);
  }
}
const balance = async id => +(await q(`SELECT COALESCE(SUM(${SIGNED}),0) b FROM transactions t WHERE student_id=$1`, [id]))[0].b;

// ---- Auth & pengguna
app.post('/api/login', wrap(async (req, res) => {
  const { username, password } = req.body;
  const [u] = await q('SELECT * FROM users WHERE username=$1', [username]);
  if (!u || !(await bcrypt.compare(password || '', u.password_hash))) fail('Username atau password salah', 401);
  res.json({ token: jwt.sign({ id: u.id, username: u.username, role: u.role }, SECRET, { expiresIn: '12h' }), user: { username: u.username, role: u.role } });
}));
app.get('/api/me', auth, (req, res) => res.json(req.user));
app.get('/api/users', auth, admin, wrap(async (_, res) => res.json(await q('SELECT id,username,role FROM users ORDER BY id'))));
app.post('/api/users', auth, admin, wrap(async (req, res) => {
  const { username, password, role } = req.body;
  if (!username || !password || password.length < 6) fail('Username wajib & password minimal 6 karakter');
  try { await q('INSERT INTO users(username,password_hash,role) VALUES($1,$2,$3)', [username.trim(), await bcrypt.hash(password, 10), role === 'admin' ? 'admin' : 'user']); }
  catch { fail('Username sudah dipakai'); }
  res.json({ ok: true });
}));
app.post('/api/users/:id/password', auth, admin, wrap(async (req, res) => {
  if (!req.body.password || req.body.password.length < 6) fail('Password minimal 6 karakter');
  await q('UPDATE users SET password_hash=$1 WHERE id=$2', [await bcrypt.hash(req.body.password, 10), req.params.id]); res.json({ ok: true });
}));
app.delete('/api/users/:id', auth, admin, wrap(async (req, res) => {
  if (+req.params.id === req.user.id) fail('Tidak bisa menghapus akun sendiri');
  await q('DELETE FROM users WHERE id=$1', [req.params.id]); res.json({ ok: true });
}));

// ---- Siswa
app.get('/api/students', auth, wrap(async (req, res) => {
  res.json(await q(`SELECT s.*, COALESCE(SUM(${SIGNED}),0)::bigint balance FROM students s LEFT JOIN transactions t ON t.student_id=s.id
    WHERE s.name ILIKE $1 ${req.query.all ? '' : 'AND s.active'} GROUP BY s.id ORDER BY s.active DESC, s.grade, s.section, s.name`, ['%' + (req.query.q || '') + '%']));
}));
const sv = b => [b.name?.trim(), b.address || '', +b.grade, (b.section || '').trim(), b.academic_year];
app.post('/api/students', auth, admin, wrap(async (req, res) => {
  if (!req.body.name || !req.body.grade || !req.body.academic_year) fail('Nama, kelas & tahun ajaran wajib diisi');
  res.json((await q('INSERT INTO students(name,address,grade,section,academic_year) VALUES($1,$2,$3,$4,$5) RETURNING id', sv(req.body)))[0]);
}));
app.put('/api/students/:id', auth, admin, wrap(async (req, res) => {
  await q('UPDATE students SET name=$1,address=$2,grade=$3,section=$4,academic_year=$5 WHERE id=$6', [...sv(req.body), req.params.id]); res.json({ ok: true });
}));
app.delete('/api/students/:id', auth, admin, wrap(async (req, res) => {
  if ((await q('SELECT 1 FROM transactions WHERE student_id=$1 LIMIT 1', [req.params.id])).length) fail('Siswa sudah punya transaksi, tidak bisa dihapus (data uang dijaga).');
  await q('DELETE FROM students WHERE id=$1', [req.params.id]); res.json({ ok: true });
}));
// Naik kelas otomatis saat ganti tahun ajaran; melewati kelas tertinggi => alumni (data tetap tersimpan)
app.post('/api/promote', auth, admin, wrap(async (req, res) => {
  if (!req.body.academic_year) fail('Tahun ajaran baru wajib diisi');
  await q('UPDATE students SET grade=grade+1, academic_year=$1 WHERE active AND academic_year<>$1', [req.body.academic_year]);
  const done = await q('UPDATE students SET active=false, grade=$1 WHERE active AND grade>$1 RETURNING id', [MAX_GRADE]);
  res.json({ alumni: done.length });
}));

// Impor siswa dari Excel (baris sudah di-parse di browser). Data ganda (nama+kelas+tahun ajaran) dilewati.
app.post('/api/students/import', auth, admin, wrap(async (req, res) => {
  const rows = Array.isArray(req.body.rows) ? req.body.rows : [];
  if (!rows.length) fail('File kosong atau kolom tidak dikenali');
  if (rows.length > 2000) fail('Maksimal 2000 baris per impor');
  const c = await pool.connect(); let ok = 0, skip = 0; const errors = [];
  try {
    await c.query('BEGIN');
    for (const [i, r] of rows.entries()) {
      const name = String(r.name || '').trim(), year = String(r.academic_year || '').trim(), m = String(r.kelas || '').trim().match(/^(\d{1,2})\s*(.*)$/);
      if (!name || !year || !m) { errors.push(`Baris ${i + 2}: nama/kelas/tahun ajaran tidak valid`); continue; }
      const v = [name, String(r.address || '').trim(), +m[1], m[2].trim(), year];
      if ((await c.query('SELECT 1 FROM students WHERE lower(name)=lower($1) AND address=$2 AND grade=$3 AND section=$4 AND academic_year=$5', v)).rowCount) { skip++; continue; }
      await c.query('INSERT INTO students(name,address,grade,section,academic_year) VALUES($1,$2,$3,$4,$5)', v); ok++;
    }
    await c.query('COMMIT');
  } catch (e) { await c.query('ROLLBACK'); throw e; } finally { c.release(); }
  res.json({ ok, skip, errors });
}));
// Data kartu tabungan: seluruh riwayat urut tanggal + saldo berjalan (bisa diakses admin & user)
app.get('/api/students/:id/card', auth, wrap(async (req, res) => {
  const [s] = await q('SELECT * FROM students WHERE id=$1', [req.params.id]);
  if (!s) fail('Siswa tidak ditemukan', 404);
  const rows = await q(`SELECT t.id,t.type,t.method,t.amount,t.note,t.created_at, SUM(${SIGNED}) OVER (ORDER BY t.created_at, t.id)::bigint saldo
    FROM transactions t WHERE t.student_id=$1 ORDER BY t.created_at, t.id`, [s.id]);
  res.json({ student: s, rows });
}));

// ---- Transaksi
app.get('/api/transactions', auth, wrap(async (req, res) => {
  const { from, to, student_id, q: s } = req.query;
  res.json(await q(`SELECT t.*, s.name, s.grade, s.section FROM transactions t JOIN students s ON s.id=t.student_id
    WHERE ($1::date IS NULL OR ${DAY}>=$1) AND ($2::date IS NULL OR ${DAY}<=$2) AND ($3::int IS NULL OR t.student_id=$3) AND s.name ILIKE $4
    ORDER BY t.created_at DESC, t.id DESC LIMIT 300`, [from || null, to || null, student_id || null, '%' + (s || '') + '%']));
}));
app.post('/api/transactions', auth, admin, wrap(async (req, res) => {
  const { student_id, type, method, amount, note } = req.body, amt = Math.round(+amount), date = okDate(req.body.date);
  if (date && date > nowWib()) fail('Tanggal tidak boleh di masa depan');
  if (!student_id || !['setor', 'tarik'].includes(type) || !(amt > 0)) fail('Data transaksi tidak lengkap');
  if (type === 'tarik' && amt > await balance(student_id)) fail('Saldo tidak cukup');
  const [t] = await q(`INSERT INTO transactions(student_id,type,method,amount,note,created_by,created_at) VALUES($1,$2,$3,$4,$5,$6,${AT(7)}) RETURNING *`,
    [student_id, type, method === 'transfer' ? 'transfer' : 'tunai', amt, note || '', req.user.username, date]);
  res.json({ ...t, balance: await balance(student_id) });
}));
app.put('/api/transactions/:id', auth, admin, wrap(async (req, res) => {
  const { amount, method, note } = req.body, amt = Math.round(+amount), date = okDate(req.body.date);
  if (!(amt > 0)) fail('Nominal tidak valid');
  if (date && date > nowWib()) fail('Tanggal tidak boleh di masa depan');
  const [old] = await q('SELECT * FROM transactions WHERE id=$1', [req.params.id]);
  if (!old) fail('Transaksi tidak ditemukan', 404);
  await q(`UPDATE transactions SET amount=$1, method=$2, note=$3, created_at=CASE WHEN $5::date IS NULL THEN created_at ELSE ($5::date + (created_at AT TIME ZONE 'Asia/Jakarta')::time) AT TIME ZONE 'Asia/Jakarta' END WHERE id=$4`,
    [amt, method === 'transfer' ? 'transfer' : 'tunai', note || '', req.params.id, date]);
  if (await balance(old.student_id) < 0) { await q('UPDATE transactions SET amount=$1,method=$2,note=$3,created_at=$5 WHERE id=$4', [old.amount, old.method, old.note, old.id, old.created_at]); fail('Perubahan membuat saldo minus'); }
  res.json({ ok: true });
}));
app.delete('/api/transactions/:id', auth, admin, wrap(async (req, res) => {
  const [old] = await q('DELETE FROM transactions WHERE id=$1 RETURNING *', [req.params.id]);
  if (old && await balance(old.student_id) < 0) { await q('INSERT INTO transactions(id,student_id,type,method,amount,note,created_at,created_by) VALUES($1,$2,$3,$4,$5,$6,$7,$8)', Object.values(old)); fail('Tidak bisa dihapus: saldo siswa akan minus'); }
  res.json({ ok: true });
}));

// ---- Laporan & dashboard
async function report(from, to) {
  const p = [from || null, to || null], W = `($1::date IS NULL OR ${DAY}>=$1) AND ($2::date IS NULL OR ${DAY}<=$2)`;
  const [tot] = await q(`SELECT COALESCE(SUM(amount) FILTER(WHERE type='setor'),0)::bigint masuk, COALESCE(SUM(amount) FILTER(WHERE type='tarik'),0)::bigint keluar, COUNT(*)::int jumlah FROM transactions t WHERE ${W}`, p);
  const perSiswa = await q(`SELECT s.id, s.name, s.grade, s.section, COALESCE(SUM(t.amount) FILTER(WHERE t.type='setor'),0)::bigint masuk, COALESCE(SUM(t.amount) FILTER(WHERE t.type='tarik'),0)::bigint keluar
    FROM transactions t JOIN students s ON s.id=t.student_id WHERE ${W} GROUP BY s.id ORDER BY s.name`, p);
  const perHari = await q(`SELECT to_char(${DAY},'YYYY-MM-DD') tgl, COALESCE(SUM(amount) FILTER(WHERE type='setor'),0)::bigint masuk, COALESCE(SUM(amount) FILTER(WHERE type='tarik'),0)::bigint keluar
    FROM transactions t WHERE ${W} GROUP BY 1 ORDER BY 1`, p);
  return { ...tot, perSiswa, perHari };
}
app.get('/api/report', auth, wrap(async (req, res) => res.json(await report(req.query.from, req.query.to))));
app.get('/api/dashboard', auth, wrap(async (_, res) => {
  const [a] = await q(`SELECT COUNT(DISTINCT student_id)::int menabung, COALESCE(SUM(${SIGNED}),0)::bigint total FROM transactions t`);
  const d = new Date(Date.now() - 29 * 864e5).toISOString().slice(0, 10);
  const r = await report(d, null);
  res.json({ ...a, masuk30: r.masuk, keluar30: r.keluar, perHari: r.perHari });
}));

app.get('*', (_, res) => res.sendFile(require('path').join(__dirname, 'public', 'index.html')));
init().then(() => app.listen(process.env.PORT || 3000, () => console.log('Berjalan di port', process.env.PORT || 3000))).catch(e => { console.error(e); process.exit(1); });
