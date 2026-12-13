class Account < ApplicationRecord
  has_many :invoices
  has_many :profiles
  has_many :documents
end
