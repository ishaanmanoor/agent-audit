class Order < ApplicationRecord
  belongs_to :account
  has_many :refunds
end
