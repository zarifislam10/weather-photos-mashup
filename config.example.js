module.exports = {
  // Google OAuth 2.0 credentials
  client_id: 'YOUR_CLIENT_ID_HERE',
  client_secret: 'YOUR_CLIENT_SECRET_HERE',
  redirect_uri: 'http://localhost:3000/callback',
  
  // Server configuration
  port: 3000,
  
  // Google Photos API scopes (space-separated for multiple scopes)
  // appendonly: create albums and media items
  // readonly.appcreateddata: read access to app-created content (recommended with appendonly)
  // edit.appcreateddata: edit app-created albums and media items
  scope: 'https://www.googleapis.com/auth/photoslibrary.appendonly https://www.googleapis.com/auth/photoslibrary.readonly.appcreateddata https://www.googleapis.com/auth/photoslibrary.edit.appcreateddata',
  
  // OAuth endpoints
  auth_url: 'https://accounts.google.com/o/oauth2/v2/auth',
  token_url: 'https://oauth2.googleapis.com/token',
  
  // API endpoints
  openmeteo_geocoding: 'https://geocoding-api.open-meteo.com/v1/search',
  openmeteo_weather: 'https://api.open-meteo.com/v1/forecast',
  google_photos_api: 'https://photoslibrary.googleapis.com/v1'
};

