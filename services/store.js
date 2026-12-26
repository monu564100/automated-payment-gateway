const fs = require('fs');
const path = require('path');
const crypto = require('crypto');
const { MerchantModel, OrderModel, connectMongo, getIsConnected } = require('./mongo');

const DB_PATH = path.join(__dirname, '..', 'data', 'store.json');

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const hash = crypto.scryptSync(password, salt, 64).toString('hex');
  return `${salt}:${hash}`;
}

function verifyPassword(password, storedHash) {
  if (!password || !storedHash) return false;
  if (!storedHash.includes(':')) {
    return storedHash === password;
  }
  const [salt, keyHex] = storedHash.split(':');
  const derived = crypto.scryptSync(password, salt, 64);
  const keyBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== keyBuf.length) return false;
  return crypto.timingSafeEqual(derived, keyBuf);
}

function sanitizeMerchant(merchant) {
  if (!merchant) return null;
  const { password, gmailAppPass, ...safe } = merchant;
  return {
    ...safe,
    hasGmailAppPass: Boolean(gmailAppPass)
  };
}

class Store {
  constructor() {
    this.data = {
      merchants: {},
      orders: {}
    };
    this.mongoReady = false;
    this.loadLocal();
    this.ensureDefaultMerchant();
    this.initMongo();
  }

  loadLocal() {
    try {
      if (fs.existsSync(DB_PATH)) {
        const raw = fs.readFileSync(DB_PATH, 'utf-8');
        this.data = JSON.parse(raw);
        if (!this.data.merchants) this.data.merchants = {};
        if (!this.data.orders) this.data.orders = {};
      }
    } catch (e) {
      console.warn('[Store] Could not load local store.json, using defaults:', e.message);
    }
  }

  saveLocal() {
    try {
      const dir = path.dirname(DB_PATH);
      if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
      fs.writeFileSync(DB_PATH, JSON.stringify(this.data, null, 2), 'utf-8');
    } catch (e) {
      console.error('[Store] Local save failed:', e.message);
    }
  }

  async initMongo() {
    try {
      const connected = await connectMongo();
      if (!connected) return;
      this.mongoReady = true;

      // Sync existing records to MongoDB or load from MongoDB
      const countMerchants = await MerchantModel.countDocuments();
      if (countMerchants === 0) {
        console.log('[Store] Seeding local data to MongoDB Atlas...');
        await this.syncAllToMongo();
      } else {
        console.log('[Store] Loading data from MongoDB Atlas...');
        await this.loadFromMongo();
      }
    } catch (err) {
      console.error('[Store] MongoDB sync error:', err.message);
    }
  }

  async syncAllToMongo() {
    try {
      for (const m of Object.values(this.data.merchants)) {
        await MerchantModel.findOneAndUpdate({ id: m.id }, m, { upsert: true, returnDocument: 'after' });
      }
      for (const o of Object.values(this.data.orders)) {
        await OrderModel.findOneAndUpdate({ orderId: o.orderId }, o, { upsert: true, returnDocument: 'after' });
      }
      console.log('[Store] Initial seed to MongoDB Atlas complete.');
    } catch (err) {
      console.error('[Store] Seed to MongoDB failed:', err.message);
    }
  }

  async loadFromMongo() {
    try {
      const merchants = await MerchantModel.find({}).lean();
      for (const m of merchants) {
        this.data.merchants[m.id] = m;
      }
      const orders = await OrderModel.find({}).lean();
      for (const o of orders) {
        this.data.orders[o.orderId] = o;
      }
      this.saveLocal();
      console.log(`[Store] Synced from MongoDB Atlas: ${merchants.length} merchants, ${orders.length} orders.`);
    } catch (err) {
      console.error('[Store] Loading from MongoDB failed:', err.message);
    }
  }

  ensureDefaultMerchant() {
    if (Object.keys(this.data.merchants).length === 0) {
      const defaultId = 'merch_default';
      const defaultApiKey = process.env.DEFAULT_API_KEY || `aura_live_${crypto.randomBytes(16).toString('hex')}`;
      const defaultPassword = process.env.DEFAULT_ADMIN_PASSWORD || crypto.randomBytes(12).toString('hex');
      const defaultMerchant = {
        id: defaultId,
        name: process.env.PAYEE_NAME || 'Merchant',
        email: (process.env.GMAIL_USER || 'admin@example.com').toLowerCase().trim(),
        password: hashPassword(defaultPassword),
        businessName: process.env.BUSINESS_NAME || 'AuraPay Store',
        upiId: process.env.UPI_ID || '',
        qrImagePath: '/uploads/default-qr.jpeg',
        gmailUser: process.env.GMAIL_USER || '',
        gmailAppPass: process.env.GMAIL_APP_PASS || '',
        apiKey: defaultApiKey,
        isOnboarded: Boolean(process.env.UPI_ID && process.env.GMAIL_USER && process.env.GMAIL_APP_PASS),
        createdAt: new Date().toISOString()
      };
      this.data.merchants[defaultId] = defaultMerchant;
      this.saveLocal();
    }
  }

  createMerchant(data) {
    const id = `merch_${Date.now().toString(36)}_${Math.random().toString(36).substring(2, 6)}`;
    const apiKey = `aura_live_${crypto.randomBytes(16).toString('hex')}`;
    const merchant = {
      id,
      name: data.name || 'Merchant',
      email: data.email.toLowerCase().trim(),
      password: hashPassword(data.password),
      businessName: data.businessName || `${data.name}'s Store`,
      upiId: data.upiId || '',
      qrImagePath: data.qrImagePath || '/uploads/default-qr.jpeg',
      gmailUser: data.gmailUser || data.email,
      gmailAppPass: data.gmailAppPass || '',
      apiKey,
      isOnboarded: false,
      createdAt: new Date().toISOString()
    };
    this.data.merchants[id] = merchant;
    this.saveLocal();

    // Persist to MongoDB
    MerchantModel.findOneAndUpdate({ id }, merchant, { upsert: true }).catch(err => {
      console.error('[Store] Mongo Merchant insert error:', err.message);
    });

    return merchant;
  }

  getMerchantById(id) {
    return this.data.merchants[id] || null;
  }

  getMerchantByEmail(email) {
    if (!email) return null;
    const clean = email.toLowerCase().trim();
    return Object.values(this.data.merchants).find(m => m.email === clean) || null;
  }

  getMerchantByApiKey(apiKey) {
    if (!apiKey) return null;
    return Object.values(this.data.merchants).find(m => m.apiKey === apiKey) || null;
  }

  updateMerchant(id, updates) {
    const m = this.data.merchants[id];
    if (!m) return null;
    Object.assign(m, updates);
    this.saveLocal();

    // Persist to MongoDB
    MerchantModel.findOneAndUpdate({ id }, { $set: updates }).catch(err => {
      console.error('[Store] Mongo Merchant update error:', err.message);
    });

    return m;
  }

  createOrder(data) {
    const orderId = data.orderId || `PAY-${Date.now().toString().slice(-6)}-${Math.floor(100 + Math.random() * 900)}`;
    const order = {
      orderId,
      merchantId: data.merchantId,
      amount: parseFloat(data.amount),
      customerName: data.customerName || 'Customer',
      customerEmail: data.customerEmail || '',
      note: data.note || `Payment #${orderId}`,
      status: 'PENDING',
      dynamicUpiUrl: data.dynamicUpiUrl || '',
      dynamicQrDataUrl: data.dynamicQrDataUrl || '',
      createdAt: new Date().toISOString(),
      verifiedAt: null,
      paymentDetails: null
    };
    this.data.orders[orderId] = order;
    this.saveLocal();

    // Persist to MongoDB
    OrderModel.findOneAndUpdate({ orderId }, order, { upsert: true }).catch(err => {
      console.error('[Store] Mongo Order insert error:', err.message);
    });

    return order;
  }

  getOrder(orderId) {
    return this.data.orders[orderId] || null;
  }

  updateOrder(orderId, updates) {
    const order = this.data.orders[orderId];
    if (!order) return null;
    Object.assign(order, updates);
    this.saveLocal();

    // Persist to MongoDB
    OrderModel.findOneAndUpdate({ orderId }, { $set: updates }).catch(err => {
      console.error('[Store] Mongo Order update error:', err.message);
    });

    return order;
  }

  getOrdersByMerchant(merchantId) {
    return Object.values(this.data.orders)
      .filter(o => o.merchantId === merchantId)
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt));
  }

  getPendingOrdersByMerchant(merchantId) {
    const now = Date.now();
    const MAX_AGE_MS = 30 * 60 * 1000; // 30 minutes maximum pending window
    return Object.values(this.data.orders)
      .filter(o => {
        if (o.merchantId !== merchantId || o.status !== 'PENDING') return false;
        const age = now - new Date(o.createdAt).getTime();
        return age <= MAX_AGE_MS;
      })
      .sort((a, b) => new Date(b.createdAt) - new Date(a.createdAt)); // Newest first
  }

  allocateUniqueAmount(merchantId, baseAmount, maxOffsets = 50) {
    const pending = this.getPendingOrdersByMerchant(merchantId);
    const used = new Set(pending.map(o => (o.amount || 0).toFixed(2)));
    let finalAmount = parseFloat(baseAmount);
    let offset = 0;
    while (used.has(finalAmount.toFixed(2)) && offset < maxOffsets) {
      offset++;
      finalAmount = parseFloat((baseAmount + offset * 0.01).toFixed(2));
    }
    return finalAmount;
  }
}

const storeInstance = new Store();
storeInstance.hashPassword = hashPassword;
storeInstance.verifyPassword = verifyPassword;
storeInstance.sanitizeMerchant = sanitizeMerchant;
module.exports = storeInstance;
