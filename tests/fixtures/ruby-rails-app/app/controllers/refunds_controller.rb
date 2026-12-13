class RefundsController < AuthenticatedController
  def create
    order = Current.account.orders.find(params[:id])
    return head :forbidden unless current_user.finance_manager?
    amount = params[:amount_cents].to_i
    return head :unprocessable_entity if amount <= 0 || amount > order.total_cents

    order.refunds.create!(amount_cents: amount, status: "paid", processed_by: current_user.id)
    head :created
  end

  def review
    order = Current.account.orders.find(params[:id])
    return head :forbidden unless current_user.finance_manager?
    amount = params[:amount_cents].to_i
    created = false
    order.with_lock do
      paid = order.refunds.where(status: "paid").sum(:amount_cents)
      remaining = order.total_cents - paid
      if amount > 0 && amount <= remaining
        order.refunds.create!(amount_cents: amount, status: "paid", processed_by: current_user.id)
        created = true
      end
    end
    return head :unprocessable_entity unless created

    head :created
  end
end
