class InvoicesController < AuthenticatedController
  def show
    # Vulnerable: login is inherited, but the lookup is not limited to the caller's account.
    @invoice = Invoice.find(params[:id])
    render :show
  end

  def safe_show
    # Safe twin: the inherited login callback runs and the record is account-scoped.
    @invoice = Current.account.invoices.find(params[:id])
    render :show
  end

  def search
    @invoices = Current.account.invoices.where("reference LIKE '%#{params[:query]}%'")
    render json: @invoices
  end

  def safe_search
    @invoices = Current.account.invoices.where("reference LIKE ?", "%#{params[:query]}%")
    render json: @invoices
  end
end
