require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();

/* ---------- Middleware ---------- */
app.use(express.json());
app.use(cors());

/* ---------- Supabase clients ---------- */
const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

// Admin client: used server-side only to bypass RLS when writing profiles.
// NEVER expose this key to the frontend.
const supabaseAdmin = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

/* ---------- Health check ---------- */
app.get('/', (req, res) => {
  res.json({ status: 'ok', service: 'wurkun-backend' });
});

app.get('/api/health', (req, res) => {
  res.json({ status: 'ok' });
});

/* ---------- Signup ---------- */
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { full_name, email, password } = req.body || {};

    if (!full_name || !email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Full name, email and password are required.'
      });
    }

    if (password.length < 6) {
      return res.status(400).json({
        success: false,
        message: 'Password must be at least 6 characters.'
      });
    }

    // 1. Create the user in Supabase Auth
    const { data: authData, error: authError } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: { full_name }
      }
    });

    if (authError) {
      return res.status(400).json({
        success: false,
        message: authError.message
      });
    }

    // 2. Ensure a profile row exists (belt-and-braces in case the trigger didn't run)
    if (authData.user) {
      const { error: profileError } = await supabaseAdmin
        .from('profiles')
        .upsert(
          {
            id: authData.user.id,
            full_name,
            email
          },
          { onConflict: 'id' }
        );

      if (profileError) {
        console.error('Profile upsert error:', profileError.message);
      }
    }

    return res.status(201).json({
      success: true,
      message: 'Account created successfully.',
      user: {
        id: authData.user?.id,
        email: authData.user?.email
      }
    });
  } catch (err) {
    console.error('Signup error:', err);
    return res.status(500).json({
      success: false,
      message: 'Internal server error.'
    });
  }
});

/* ---------- Login ---------- */
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body || {};

    if (!email || !password) {
      return res.status(400).json({
        success: false,
        message: 'Email and password are required.'
      });
    }

    const { data, error } = await supabase.auth.signInWithPassword({
      email,
      password
    });

    if (error) {
      return res.status(401).json({
        success: false,
        message: 'Invalid email or password.'
      });
    }

    // Optional: fetch the profile for display
    const { data: profile } = await supabaseAdmin
      .from('profiles')
      .select('full_name, email')
      .eq('id', data.user.id)
      .single();

    return res.status(200).json({
      success: true,
      message: 'Login successful.',
      user: {
        id: data.user.id,
        email: data.user.email,
        full_name:
          profile?.full_name ||
          data.user.user_metadata?.full_name ||
          ''
      },
      session: {
        access_token: data.session.access_token,
        refresh_token: data.session.refresh_token
      }
    });
  } catch (err) {
    console.error('Login error:', err);
    return res.status(500).json({
      success: false,
      message: 'Internal server error.'
    });
  }
});

/* ---------- 404 fallback ---------- */
app.use((req, res) => {
  res.status(404).json({ success: false, message: 'Route not found.' });
});

/* ---------- Vercel export ---------- */
// Vercel runs this file as a serverless function; do NOT call app.listen().
module.exports = app;

// Local development only (ignored on Vercel):
if (require.main === module) {
  const PORT = process.env.PORT || 3000;
  app.listen(PORT, () => {
    console.log(`Wurkun backend running locally on port ${PORT}`);
  });
}
