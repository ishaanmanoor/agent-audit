class ExpenseReviewsController < AuthenticatedController
  def approve
    expense = Current.account.expenses.find(params[:id])
    return head :forbidden unless current_user.finance_manager?
    return head :unprocessable_entity unless expense.status == "submitted"

    expense.update!(status: "approved", approved_by: current_user.id)
    head :no_content
  end

  def decide
    expense = Current.account.expenses.find(params[:id])
    return head :forbidden unless current_user.finance_manager?
    return head :unprocessable_entity unless expense.status == "submitted"
    return head :forbidden if expense.requester_id == current_user.id

    expense.update!(status: "approved", approved_by: current_user.id)
    head :no_content
  end
end
