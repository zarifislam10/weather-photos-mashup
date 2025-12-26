// Weather & Photos API Mashup
// - Open-Meteo API (public) + Google Photos API (OAuth 2.0)
// - Only Node.js core modules (no npm packages)
// - Callbacks only (no async/await or Promises)

// Imports - only core modules

const http = require('http');
const https = require('https');
const url = require('url');
const querystring = require('querystring');
const fs = require('fs');
const crypto = require('crypto');
const path = require('path');

const config = require('./config');

const TOKENS_FILE = path.join(__dirname, 'tokens.json');

// Helper functions for HTTP requests (using callbacks)
// - readBody: reads form data from POST requests
// - httpsGetJson: GET request, returns JSON
// - httpsPostForm: POST with form data (for OAuth token exchange)
// - httpsPostJson: POST with JSON (for Google Photos API)

function readBody(req, callback) {
  let body = '';
  req.on('data', chunk => {
    body += chunk.toString();
  });
  req.on('end', () => {
    callback(null, body);
  });
  req.on('error', error => {
    callback(error, null);
  });
}

// GET request, returns parsed JSON
function httpsGetJson(urlString, callback) {
  const parsedUrl = url.parse(urlString);
  const options = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || 443,
    path: parsedUrl.path,
    method: 'GET'
  };

  const req = https.request(options, (res) => {
    let data = '';
    res.on('data', chunk => {
      data += chunk.toString();
    });
    res.on('end', () => {
      try {
        const json = JSON.parse(data);
        callback(null, json);
      } catch (e) {
        callback(new Error(`Failed to parse JSON: ${e.message}`), null);
      }
    });
    res.on('error', error => {
      callback(error, null);
    });
  });

  req.on('error', error => {
    callback(error, null);
  });
  
  req.end();
}

// POST request with form data (used for OAuth token exchange)
function httpsPostForm(urlString, data, callback) {
  const parsedUrl = url.parse(urlString);
  const formData = querystring.stringify(data);
  
  const options = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || 443,
    path: parsedUrl.path,
    method: 'POST',
    headers: {
      'Content-Type': 'application/x-www-form-urlencoded',
      'Content-Length': Buffer.byteLength(formData)
    }
  };

  const req = https.request(options, (res) => {
    let responseData = '';
    res.on('data', chunk => {
      responseData += chunk.toString();
    });
    res.on('end', () => {
      try {
        const json = JSON.parse(responseData);
        callback(null, json);
      } catch (e) {
        callback(new Error(`Failed to parse JSON: ${e.message}`), null);
      }
    });
    res.on('error', error => {
      callback(error, null);
    });
  });

  req.on('error', error => {
    callback(error, null);
  });
  
  req.write(formData);
  req.end();
}

// POST request with JSON data (used for creating Google Photos albums)
function httpsPostJson(urlString, jsonData, headers, callback) {
  const parsedUrl = url.parse(urlString);
  const jsonString = JSON.stringify(jsonData);
  
  const options = {
    hostname: parsedUrl.hostname,
    port: parsedUrl.port || 443,
    path: parsedUrl.path,
    method: 'POST',
    headers: {
      'Content-Type': 'application/json',
      'Content-Length': Buffer.byteLength(jsonString),
      ...headers
    }
  };

  const req = https.request(options, (res) => {
    let responseData = '';
    res.on('data', chunk => {
      responseData += chunk.toString();
    });
    res.on('end', () => {
      try {
        const json = JSON.parse(responseData);
        // Check for HTTP error status codes
        if (res.statusCode >= 400) {
          callback(new Error(`API Error ${res.statusCode}: ${JSON.stringify(json)}`), null);
        } else {
          callback(null, json);
        }
      } catch (e) {
        callback(new Error(`Failed to parse JSON: ${e.message}. Response: ${responseData}`), null);
      }
    });
    res.on('error', error => {
      callback(error, null);
    });
  });

  req.on('error', error => {
    callback(error, null);
  });
  
  req.write(jsonString);
  req.end();
}

// Token management
// - loadTokens: reads tokens.json file
// - saveTokens: saves tokens to tokens.json
// - isTokenExpired: checks if token expired (refreshes 5 min before expiry)
// - refreshAccessToken: gets new token using refresh_token
// - getValidToken: wrapper that auto-refreshes if needed

function loadTokens() {
  try {
    if (fs.existsSync(TOKENS_FILE)) {
      const data = fs.readFileSync(TOKENS_FILE, 'utf8');
      return JSON.parse(data);
    }
  } catch (e) {
    console.error('Error loading tokens:', e.message);
  }
  return null;
}

function saveTokens(tokens) {
  try {
    fs.writeFileSync(TOKENS_FILE, JSON.stringify(tokens, null, 2));
  } catch (e) {
    console.error('Error saving tokens:', e.message);
  }
}

// Check if token expired (or expires in next 5 min)
function isTokenExpired(tokens) {
  if (!tokens || !tokens.expires_at) {
    return true;
  }
  return Date.now() >= (tokens.expires_at - 300000); // 5 min buffer
}

// Refresh token using refresh_token (no user interaction needed)
function refreshAccessToken(tokens, callback) {
  if (!tokens || !tokens.refresh_token) {
    callback(new Error('No refresh token available'), null);
    return;
  }
  
  const refreshData = {
    client_id: config.client_id,
    client_secret: config.client_secret,
    refresh_token: tokens.refresh_token,
    grant_type: 'refresh_token'
  };
  
  httpsPostForm(config.token_url, refreshData, (error, tokenResponse) => {
    if (error) {
      callback(error, null);
      return;
    }
    
    if (tokenResponse.error) {
      callback(new Error(tokenResponse.error_description || tokenResponse.error), null);
      return;
    }
    
    // Save new tokens
    const newTokens = {
      access_token: tokenResponse.access_token,
      refresh_token: tokenResponse.refresh_token || tokens.refresh_token,
      expires_in: tokenResponse.expires_in,
      token_type: tokenResponse.token_type || 'Bearer',
      expires_at: Date.now() + (tokenResponse.expires_in * 1000)
    };
    
    saveTokens(newTokens);
    callback(null, newTokens);
  });
}

// Gets valid token, auto-refreshes if expired
function getValidToken(callback) {
  const tokens = loadTokens();
  
  if (!tokens || !tokens.access_token) {
    callback(new Error('No access token available. Please re-authenticate.'), null);
    return;
  }
  
  if (isTokenExpired(tokens)) {
    console.log('Token expired or expiring soon. Refreshing...');
    refreshAccessToken(tokens, (error, newTokens) => {
      if (error) {
        console.error('Token refresh failed:', error);
        callback(error, null);
      } else {
        console.log('Token refreshed successfully');
        callback(null, newTokens);
      }
    });
  } else {
    callback(null, tokens);
  }
}

// Check if user authenticated
function isAuthenticated() {
  const tokens = loadTokens();
  return tokens && tokens.access_token;
}

// Utility functions
// - generateState: random string for OAuth state parameter
// - stateStore: in-memory storage for OAuth state (validates callback)
// - getTheme: converts temperature to season (Winter/Spring/Summer/Autumn)

function generateState() {
  return crypto.randomBytes(32).toString('hex');
}

const stateStore = new Map();

// Temperature -> Season mapping
function getTheme(tempF) {
  if (tempF <= 32) {
    return 'Winter';
  } else if (tempF > 32 && tempF <= 55) {
    return 'Spring';
  } else if (tempF > 55 && tempF < 70) {
    return 'Autumn';
  } else {
    return 'Summer';
  }
}

// HTML templates (for screencast reference)
// - renderHomePage: home page with form

function renderHomePage(authenticated) {
  // HTML: Home page form
  return `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Weather & Photos Mashup</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
    form { background: #f5f5f5; padding: 20px; border-radius: 8px; }
    input[type="text"] { width: 100%; padding: 10px; margin: 10px 0; box-sizing: border-box; }
    button { background: #4285f4; color: white; padding: 10px 20px; border: none; border-radius: 4px; cursor: pointer; }
    button:hover { background: #357ae8; }
    .auth-link { margin-top: 20px; padding: 10px; background: #e8f0fe; border-radius: 4px; }
    .auth-link a { color: #1a73e8; text-decoration: none; }
  </style>
</head>
<body>
  <h1>Weather & Photos Mashup</h1>
  <form method="POST" action="/submit">
    <label for="country">Enter Country:</label>
    <input type="text" id="country" name="country" placeholder="e.g., USA, Japan, France" required>
    <label for="state">Enter State/Region/City:</label>
    <input type="text" id="state" name="state" placeholder="e.g., California, Tokyo, New York" required>
    <button type="submit">Get Weather & Create Album</button>
  </form>
  ${!authenticated ? `
  <div class="auth-link">
    <p>You need to authenticate with Google Photos first:</p>
    <a href="/auth">Authenticate with Google</a>
  </div>
  ` : '<p style="color: green;">✓ Authenticated with Google Photos</p>'}
</body>
</html>
  `;
}

// Route handlers
// - handleHome: GET / (shows form)
// - handleAuth: GET /auth (redirects to Google OAuth)
// - handleOAuthCallback: GET /callback (handles OAuth callback, saves tokens)
// - handleSubmit: POST /submit (main logic: geocoding -> weather -> create album)

function handleHome(req, res) {
  const authenticated = isAuthenticated();
  const html = renderHomePage(authenticated);
  res.writeHead(200, { 'Content-Type': 'text/html' });
  res.end(html);
}

// Redirect to Google OAuth consent screen
function handleAuth(req, res) {
  const state = generateState();
  stateStore.set(state, Date.now());
  
  const authParams = {
    client_id: config.client_id,
    redirect_uri: config.redirect_uri,
    response_type: 'code',
    scope: config.scope,
    access_type: 'offline',
    prompt: 'consent',
    state: state
  };
  
  const authUrl = `${config.auth_url}?${querystring.stringify(authParams)}`;
  
  res.writeHead(302, { 'Location': authUrl });
  res.end();
}

// Handle OAuth callback: exchange code for tokens, save to tokens.json
function handleOAuthCallback(req, res) {
  const parsedUrl = url.parse(req.url, true);
  const { code, state, error } = parsedUrl.query;
  
  if (error) {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end(`<h1>OAuth Error</h1><p>${error}</p><a href="/">Go Home</a>`);
    return;
  }
  
  // Validate OAuth state (security check)
  if (!state || !stateStore.has(state)) {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end('<h1>Invalid State</h1><p>State parameter mismatch. Please try again.</p><a href="/">Go Home</a>');
    return;
  }
  
  stateStore.delete(state);
  
  if (!code) {
    res.writeHead(400, { 'Content-Type': 'text/html' });
    res.end('<h1>No Authorization Code</h1><p>Authorization code not received.</p><a href="/">Go Home</a>');
    return;
  }
  
  // Exchange authorization code for access_token and refresh_token
  const tokenData = {
    code: code,
    client_id: config.client_id,
    client_secret: config.client_secret,
    redirect_uri: config.redirect_uri,
    grant_type: 'authorization_code'
  };
  
  httpsPostForm(config.token_url, tokenData, (error, tokenResponse) => {
    if (error) {
      console.error('Token exchange error:', error);
      res.writeHead(500, { 'Content-Type': 'text/html' });
      res.end(`<h1>Error</h1><p>Failed to exchange authorization code: ${error.message}</p><a href="/">Go Home</a>`);
      return;
    }
    
    if (tokenResponse.error) {
      console.error('Token exchange error:', tokenResponse.error);
      res.writeHead(500, { 'Content-Type': 'text/html' });
      res.end(`<h1>Error</h1><p>Failed to exchange authorization code: ${tokenResponse.error_description || tokenResponse.error}</p><a href="/">Go Home</a>`);
      return;
    }
    
    // Save tokens
    saveTokens({
      access_token: tokenResponse.access_token,
      refresh_token: tokenResponse.refresh_token,
      expires_in: tokenResponse.expires_in,
      token_type: tokenResponse.token_type || 'Bearer',
      expires_at: Date.now() + (tokenResponse.expires_in * 1000)
    });
    
    // Redirect to home page
    res.writeHead(302, { 'Location': '/' });
    res.end();
  });
}

// Main handler: form submission -> geocoding -> weather -> create album
// All API calls are synchronous (nested callbacks ensure sequential execution)
function handleSubmit(req, res) {
  // Check authentication
  if (!isAuthenticated()) {
    res.writeHead(401, { 'Content-Type': 'application/json' });
    res.end(JSON.stringify({ error: 'Not authenticated. Please authenticate with Google first.' }));
    return;
  }
  
    // Read form data
    readBody(req, (error, body) => {
      if (error) {
        console.error('Error reading body:', error);
        res.writeHead(500, { 'Content-Type': 'text/html' });
        res.end('<h1>Error</h1><p>Failed to read request body</p><a href="/">Go Home</a>');
        return;
      }
      
      const formData = querystring.parse(body);
      const countryInput = formData.country;
      const stateInput = formData.state;
      
      if (!countryInput || !stateInput) {
        res.writeHead(400, { 'Content-Type': 'text/html' });
        res.end('<h1>Error</h1><p>Both country and state/region are required</p><a href="/">Go Home</a>');
        return;
      }
    
    // Normalize country names (USA variations)
    const countryNormalized = countryInput
      .replace(/^United States of America$/i, 'USA')
      .replace(/^United States$/i, 'USA')
      .replace(/^U\.S\.A\.?$/i, 'USA')
      .replace(/^U\.S\.$/i, 'USA');
    
    // Try different query formats if first one fails
    const locationQueries = [
      `${stateInput} state, ${countryNormalized}`,
      `${stateInput}, ${countryNormalized}`,
      stateInput,
      `${stateInput}, ${countryInput}`
    ];
    
    console.log('API 1: Open-Meteo Geocoding');
    
    // API 1: Geocoding (get lat/long from location name)
    let queryIndex = 0;
    let locationQuery = locationQueries[0];
    
    function tryGeocoding() {
      locationQuery = locationQueries[queryIndex];
      const geocodingUrl = `${config.openmeteo_geocoding}?name=${encodeURIComponent(locationQuery)}&count=10&language=en&format=json`;
      
        httpsGetJson(geocodingUrl, (error, geocodingResponse) => {
          if (error) {
            console.error('Geocoding error:', error);
            res.writeHead(500, { 'Content-Type': 'text/html' });
            res.end(`<h1>Error</h1><p>Failed to get location: ${error.message}</p><a href="/">Go Home</a>`);
            return;
          }
          
          // Try next query format if no results
          if ((!geocodingResponse.results || geocodingResponse.results.length === 0) && queryIndex < locationQueries.length - 1) {
            queryIndex++;
            console.log(`Trying alternative query format: ${locationQueries[queryIndex]}`);
            tryGeocoding();
            return;
          }
          
          if (!geocodingResponse.results || geocodingResponse.results.length === 0) {
            res.writeHead(404, { 'Content-Type': 'text/html' });
            res.end(`<h1>Location Not Found</h1><p>No location found for: ${stateInput}, ${countryInput}. Try using "USA" instead of "United States of America".</p><a href="/">Go Home</a>`);
            return;
          }
        
        // Prefer state-level results (admin1 field)
        let location = geocodingResponse.results[0];
        for (let i = 0; i < geocodingResponse.results.length; i++) {
          const result = geocodingResponse.results[i];
          if (result.admin1 && result.admin1.toLowerCase() === stateInput.toLowerCase()) {
            location = result;
            break;
          }
          if (result.admin1 && !location.admin1) {
            location = result;
          }
        }
        const { latitude, longitude, name, admin1 } = location;
        
        console.log('API 1 done. Calling API 2: Weather');
        
        // API 2: Get weather data (nested callback = synchronous)
        const weatherUrl = `${config.openmeteo_weather}?latitude=${latitude}&longitude=${longitude}&current=temperature_2m,wind_speed_10m&temperature_unit=fahrenheit&wind_speed_unit=mph`;
        httpsGetJson(weatherUrl, (error, weatherResponse) => {
          if (error) {
            console.error('Weather error:', error);
            res.writeHead(500, { 'Content-Type': 'text/html' });
            res.end(`<h1>Error</h1><p>Failed to get weather data: ${error.message}</p><a href="/">Go Home</a>`);
            return;
          }
          
          if (!weatherResponse.current) {
            res.writeHead(500, { 'Content-Type': 'text/html' });
            res.end('<h1>Error</h1><p>Failed to get weather data</p><a href="/">Go Home</a>');
            return;
          }
        
        const current = weatherResponse.current;
        const tempF = current.temperature_2m;
        const windSpeed = current.wind_speed_10m;
        const theme = getTheme(tempF);
        
        console.log('API 2 done. Calling API 3: Google Photos');
        
        // API 3: Create album (nested callback = synchronous)
        getValidToken((error, tokens) => {
          if (error) {
            console.error('Token error:', error);
            const errorHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Authentication Error</title>
  <style>
    body { font-family: Arial, sans-serif; max-width: 600px; margin: 50px auto; padding: 20px; }
    h1 { color: #ea4335; }
    a { color: #4285f4; text-decoration: none; }
  </style>
</head>
<body>
  <h1>Authentication Error</h1>
  <p>${error.message}</p>
  <p><a href="/auth">Re-authenticate with Google</a></p>
  <p><a href="/">Go Home</a></p>
</body>
</html>
            `;
            res.writeHead(401, { 'Content-Type': 'text/html' });
            res.end(errorHtml);
            return;
          }
          
          const placeName = name || locationQuery;
          const tempRounded = Math.round(tempF);
          const albumTitle = `${placeName} | ${theme} | ${tempRounded}°F`;
          
          const albumData = {
            album: {
              title: albumTitle
            }
          };
          
          httpsPostJson(
            `${config.google_photos_api}/albums`,
            albumData,
            {
              'Authorization': `Bearer ${tokens.access_token}`
            },
            (error, albumResponse) => {
            if (error) {
            console.error('Error creating album:', error.message);
            // HTML: Error page (album creation failed)
            const errorHtml = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Error - Weather & Photos</title>
  <style>
    body { 
      font-family: Arial, sans-serif;
      max-width: 700px; 
      margin: 50px auto;
      padding: 20px;
      background: #f5f5f5;
    }
    .container { 
      background: white; 
      padding: 30px; 
      border: 1px solid #ddd;
      border-radius: 5px;
    }
    h1 { 
      color: #ea4335; 
      margin-bottom: 10px;
    }
    .section { 
      margin: 20px 0; 
      padding: 15px; 
      background: #f9f9f9;
      border: 1px solid #e0e0e0;
      border-radius: 5px;
    }
    .section h2 { 
      margin-top: 0;
      margin-bottom: 10px; 
      color: #333;
      font-size: 16px;
    }
    .error-box { 
      background: #fee; 
      border: 1px solid #ea4335; 
      padding: 15px; 
      margin: 20px 0;
      border-radius: 5px;
    }
    .error-box h3 {
      color: #ea4335;
      margin-top: 0;
      margin-bottom: 10px;
    }
    .back-link { 
      display: block;
      text-align: center;
      margin-top: 20px; 
      color: #4285f4; 
      text-decoration: none; 
    }
    .back-link:hover { 
      text-decoration: underline;
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>⚠️ Album Creation Failed</h1>
    
    <div class="section">
      <h2>📍 Location Found</h2>
      <p><strong>${placeName}</strong>, ${countryInput}</p>
    </div>
    
    <div class="section">
      <h2>🌤️ Weather Retrieved</h2>
      <p>Temperature: ${Math.round(tempF)}°F | Wind: ${windSpeed.toFixed(1)} mph | Season: ${theme}</p>
    </div>
    
    <div class="error-box">
      <h3>Error Details</h3>
      <p><strong>${error.message}</strong></p>
      <p style="margin-top: 10px; color: #666;">Please try again or re-authenticate if the error persists.</p>
    </div>
    
    <a href="/" class="back-link">← Try Again</a>
  </div>
</body>
</html>
              `;
              res.writeHead(200, { 'Content-Type': 'text/html' });
              res.end(errorHtml);
              return;
            }
            
            console.log('API 3 done. Album created!');
            
            // HTML: Success page (inline template)
            const html = `
<!DOCTYPE html>
<html>
<head>
  <meta charset="UTF-8">
  <title>Weather & Photos Results</title>
  <style>
    body { 
      font-family: Arial, sans-serif;
      max-width: 700px; 
      margin: 50px auto;
      padding: 20px;
      background: #f5f5f5;
    }
    .container { 
      background: white; 
      padding: 30px; 
      border: 1px solid #ddd;
      border-radius: 5px;
    }
    h1 { 
      color: #333; 
      margin-bottom: 10px;
    }
    .section { 
      margin: 25px 0; 
      padding: 20px; 
      background: #f9f9f9;
      border: 1px solid #e0e0e0;
      border-radius: 5px;
    }
    .section h2 { 
      margin-top: 0;
      margin-bottom: 15px; 
      color: #333;
      font-size: 18px;
    }
    .info-row {
      margin: 10px 0;
    }
    .info-label { 
      font-weight: bold;
      color: #666;
      display: inline-block;
      width: 120px;
    }
    .info-value { 
      color: #333;
    }
    .temp-display {
      font-size: 36px;
      font-weight: bold;
      color: #4285f4;
    }
    .theme-badge { 
      display: inline-block; 
      padding: 5px 15px; 
      border-radius: 3px; 
      font-weight: bold;
      color: white;
      margin-top: 10px;
    }
    .theme-winter { background: #4a90e2; }
    .theme-spring { background: #50c878; }
    .theme-summer { background: #ff6b35; }
    .theme-autumn { background: #d2691e; }
    .album-section {
      background: #4285f4;
      color: white;
      padding: 20px;
      border-radius: 5px;
      text-align: center;
      margin-top: 20px;
    }
    .album-title {
      font-size: 18px;
      font-weight: bold;
      margin-bottom: 15px;
    }
    .album-link { 
      display: inline-block;
      padding: 10px 20px; 
      background: white; 
      color: #4285f4; 
      text-decoration: none; 
      border-radius: 3px;
      font-weight: bold;
    }
    .album-link:hover { 
      background: #f0f0f0;
    }
    .back-link { 
      display: block;
      text-align: center;
      margin-top: 20px; 
      color: #4285f4; 
      text-decoration: none; 
    }
    .back-link:hover { 
      text-decoration: underline;
    }
  </style>
</head>
<body>
  <div class="container">
    <h1>✓ Album Created Successfully!</h1>
    <p>Your weather-themed album is ready in Google Photos</p>
    
    <div class="section">
      <h2>📍 Location Information</h2>
      <div class="info-row">
        <span class="info-label">Location:</span>
        <span class="info-value">${placeName}</span>
      </div>
      <div class="info-row">
        <span class="info-label">Country:</span>
        <span class="info-value">${countryInput}</span>
      </div>
    </div>
    
    <div class="section">
      <h2>🌤️ Current Weather</h2>
      <div class="info-row">
        <span class="info-label">Temperature:</span>
        <span class="temp-display">${Math.round(tempF)}°F</span>
      </div>
      <div class="info-row">
        <span class="info-label">Wind Speed:</span>
        <span class="info-value">${windSpeed.toFixed(1)} mph</span>
      </div>
      <div class="info-row">
        <span class="info-label">Season:</span>
        <span class="theme-badge theme-${theme.toLowerCase()}">${theme}</span>
      </div>
    </div>
    
    <div class="album-section">
      <div class="album-title">📸 ${albumTitle}</div>
      ${albumResponse.productUrl ? `<a href="${albumResponse.productUrl}" target="_blank" class="album-link">View in Google Photos →</a>` : ''}
    </div>
    
    <a href="/" class="back-link">← Create Another Album</a>
  </div>
</body>
</html>
            `;
            
            res.writeHead(200, { 'Content-Type': 'text/html' });
            res.end(html);
          }
        );
        }); // Close getValidToken callback
      });
    });
    } // Close tryGeocoding function
    
    // Start the geocoding attempt
    tryGeocoding();
  });
}

// Server setup
// Routes: GET /, GET /auth, GET /callback, POST /submit

const server = http.createServer((req, res) => {
  const parsedUrl = url.parse(req.url, true);
  const pathname = parsedUrl.pathname;
  const method = req.method;
  
  if (pathname === '/' && method === 'GET') {
    handleHome(req, res);
  } else if (pathname === '/auth' && method === 'GET') {
    handleAuth(req, res);
  } else if (pathname === '/callback' && method === 'GET') {
    handleOAuthCallback(req, res);
  } else if (pathname === '/submit' && method === 'POST') {
    handleSubmit(req, res);
  } else {
    res.writeHead(404, { 'Content-Type': 'text/html' });
    res.end('<h1>404 Not Found</h1><a href="/">Go Home</a>');
  }
});

server.listen(config.port, () => {
  console.log(`Server running at http://localhost:${config.port}`);
});
