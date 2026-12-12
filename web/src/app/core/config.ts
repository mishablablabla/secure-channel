export const config = {
  apiUrl: 'http://localhost:5080',
  keycloak: { url: 'http://localhost:8080', realm: 'oidc-lab', clientId: 'lab-spa' },
  redirectUri: `${window.location.origin}/`,
};
