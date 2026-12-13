class Account < ApplicationRecord
  has_many :invoices
  has_many :profiles
  has_many :documents
  has_many :expenses
  has_many :orders
end
