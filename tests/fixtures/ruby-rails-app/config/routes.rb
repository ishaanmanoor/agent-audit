Rails.application.routes.draw do
  resources :invoices, only: [:show]
  get "/safe/invoices/:id", to: "invoices#safe_show"
  patch "/profiles/:id", to: "profiles#update"
  patch "/safe/profiles/:id", to: "profiles#safe_update"
  get "/invoice-search", to: "invoices#search"
  get "/safe/invoice-search", to: "invoices#safe_search"
  get "/notes/preview", to: "notes#preview"
  get "/safe/notes/preview", to: "notes#safe_preview"
  post "/imports", to: "imports#create"
  post "/safe/imports", to: "imports#safe_create"
  get "/documents/:name", to: "documents#show"
  get "/safe/documents/:name", to: "documents#safe_show"
end
