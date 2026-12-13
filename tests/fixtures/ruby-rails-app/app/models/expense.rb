class Expense < ApplicationRecord
  belongs_to :account
  belongs_to :requester, class_name: "User"
end
