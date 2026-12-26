require('dotenv').config();
const express = require('express');
const cors = require('cors');
const { createClient } = require('@supabase/supabase-js');

const app = express();
app.use(express.json());
app.use(cors());

const supabase = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_ANON_KEY
);

// 管理员客户端，用于绕过 RLS 写入 profile（仅服务端使用）
const supabaseAdmin = createClient(
  process.env.SUPABASE_URL,
  process.env.SUPABASE_SERVICE_ROLE_KEY,
  { auth: { autoRefreshToken: false, persistSession: false } }
);

// 健康检查
app.get('/', (req, res) => {
  res.json({ status: 'ok', service: 'wurkun-backend' });
});

// ============ 注册 ============
app.post('/api/auth/signup', async (req, res) => {
  try {
    const { full_name, email, password } = req.body;

    // 基础校验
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

    // 1. 在 Supabase Auth 中创建用户
    const { data: authData, error: authError } = await supabase.auth.signUp({
      email,
      password,
      options: {
        data: { full_name }  // 存入 raw_user_meta_data
      }
    });

    if (authError) {
      return res.status(400).json({
        success: false,
        message: authError.message
      });
    }

    // 2. 如果 trigger 未自动创建 profile，手动补一条（保险）
    if (authData.user) {
      const { error: profileError } = await supabaseAdmin
        .from('profiles')
        .upsert({
          id: authData.user.id,
          full_name,
          email
        }, { onConflict: 'id' });

      // profile 写入失败不阻断注册，只记录日志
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

// ============ 登录 ============
app.post('/api/auth/login', async (req, res) => {
  try {
    const { email, password } = req.body;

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

    // 获取用户 profile（可选，方便前端展示）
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
        full_name: profile?.full_name || data.user.user_metadata?.full_name || ''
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

// 启动
const PORT = process.env.PORT || 10000;
app.listen(PORT, '0.0.0.0', () => {
  console.log(`Wurkun backend running on port ${PORT}`);
});