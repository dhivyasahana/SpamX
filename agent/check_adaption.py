
import os
from dotenv import load_dotenv
from adaption import Adaption

load_dotenv()

client = Adaption(api_key=os.environ["ADAPTION_API_KEY"])

models = client.models.list(type="hosted")

for model in models.data:
    print(model.id)
