class InvoicesController < AuthenticatedController
  def show
    @invoice = Invoice.find(params[:id])
    render :show
  end

  def receipt
    @invoice = Current.account.invoices.find(params[:id])
    render :show
  end

  def search
    @invoices = Current.account.invoices.where("reference LIKE '%#{params[:query]}%'")
    render json: @invoices
  end

  def lookup
    @invoices = Current.account.invoices.where("reference LIKE ?", "%#{params[:query]}%")
    render json: @invoices
  end
end
