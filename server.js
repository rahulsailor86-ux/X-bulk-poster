
import express from "express";
import session from "express-session";
import crypto from "crypto";
import "dotenv/config";

const app = express();

app.use(express.json());

app.set("trust proxy", 1);

app.use(session({
  secret: process.env.SESSION_SECRET,
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    secure: process.env.NODE_ENV === "production",
    sameSite: "lax"
  }
}));

const {
  X_CLIENT_ID,
  X_CLIENT_SECRET,
  X_CALLBACK_URL,
  SESSION_SECRET
} = process.env;

function base64url(buffer) {
  return buffer.toString("base64url");
}

function randomString(bytes = 32) {
  return base64url(crypto.randomBytes(bytes));
}

function challenge(verifier) {
  return base64url(
    crypto.createHash("sha256").update(verifier).digest()
  );
}

app.get("/", (req, res) => {
  res.send(`
    <h1>X Bulk Poster</h1>
    <p>Connect your X account to continue.</p>
    <a href="/auth/x">Connect X Account</a>
  `);
});

app.get("/auth/x", (req, res) => {
  if (!X_CLIENT_ID || !SESSION_SECRET) {
    return res.status(500).send("Server configuration missing");
  }

  const state = randomString();
  const verifier = randomString(48);

  req.session.oauth = { state, verifier };

  const params = new URLSearchParams({
    response_type: "code",
    client_id: X_CLIENT_ID,
    redirect_uri: X_CALLBACK_URL,
    scope: "tweet.read tweet.write users.read offline.access",
    state,
    code_challenge: challenge(verifier),
    code_challenge_method: "S256"
  });

  res.redirect(
    "https://twitter.com/i/oauth2/authorize?" + params
  );
});

app.get("/auth/x/callback", async (req, res) => {
  try {
    const { code, state, error } = req.query;
    const saved = req.session.oauth;

    if (error) return res.status(400).send("X login cancelled");

    if (!saved || state !== saved.state || !code) {
      return res.status(400).send("Invalid OAuth state");
    }

    const body = new URLSearchParams({
      code,
      grant_type: "authorization_code",
      client_id: X_CLIENT_ID,
      redirect_uri: X_CALLBACK_URL,
      code_verifier: saved.verifier
    });

    const headers = {
      "Content-Type": "application/x-www-form-urlencoded"
    };

    if (X_CLIENT_SECRET) {
      headers.Authorization = "Basic " +
        Buffer.from(
          `${X_CLIENT_ID}:${X_CLIENT_SECRET}`
        ).toString("base64");
    }

    const response = await fetch(
      "https://api.x.com/2/oauth2/token",
      {
        method: "POST",
        headers,
        body
      }
    );

    const tokens = await response.json();

    if (!response.ok || !tokens.access_token) {
      return res.status(400).json(tokens);
    }

    req.session.xToken = tokens.access_token;
    delete req.session.oauth;

    res.send("X account connected successfully!");
  } catch (err) {
    res.status(500).send("Login failed");
  }
});

app.post("/api/post", async (req, res) => {
  try {
    if (!req.session.xToken) {
      return res.status(401).send("Connect X account first");
    }

    const { text } = req.body;

    if (!text || text.length > 280) {
      return res.status(400).send("Tweet must be 1-280 characters");
    }

    const response = await fetch("https://api.x.com/2/tweets", {
      method: "POST",
      headers: {
        Authorization: `Bearer ${req.session.xToken}`,
        "Content-Type": "application/json"
      },
      body: JSON.stringify({ text })
    });

    const result = await response.json();
    res.status(response.status).json(result);
  } catch (err) {
    res.status(500).send("Posting failed");
  }
});

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => {
  console.log(`X Bulk Poster running on port ${PORT}`);
});
