Rails.application.routes.draw do
  resources :invoices, only: [:show]
  get "/invoices/:id/receipt", to: "invoices#receipt"
  patch "/profiles/:id", to: "profiles#update"
  patch "/profiles/:id/settings", to: "profiles#update_settings"
  get "/invoice-search", to: "invoices#search"
  get "/invoice-lookup", to: "invoices#lookup"
  get "/notes/preview", to: "notes#preview"
  get "/notes/rendered", to: "notes#rendered"
  post "/imports", to: "imports#create"
  post "/imports/restore", to: "imports#restore"
  get "/documents/:name", to: "documents#show"
  get "/downloads/:name", to: "documents#download"
end
