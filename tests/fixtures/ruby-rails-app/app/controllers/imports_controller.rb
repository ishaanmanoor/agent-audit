class ImportsController < AuthenticatedController
  def create
    preferences = Marshal.load(Base64.decode64(params[:state]))
    render json: preferences
  end

  def restore
    preferences = JSON.parse(params[:state])
    render json: preferences
  end
end
